//! Integration tests for the HTTP endpoints, authentication,
//! authorization, and database setup.

use std::{
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::connect_info::MockConnectInfo,
    http::{Request, StatusCode, header},
    response::Response,
};
use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use task_management_api::{
    auth::{
        Claims, JwtService,
        jwt::{JWT_AUDIENCE, JWT_ISSUER},
    },
    config::{AuthRateLimitConfig, DEFAULT_ARGON2_MAX_CONCURRENCY, RateLimitRule},
    db, routes,
    services::PLACEHOLDER_PASSWORD_HASH,
    state::AppState,
    validation::MAX_PASSWORD_LENGTH,
};
use tower::ServiceExt;

const TEST_JWT_SECRET: &str = "integration-test-secret-32-bytes-minimum-0123456789ABCDEF";
const OTHER_JWT_SECRET: &str = "another-integration-secret-key-0123456789-ABCDEFGHIJ";
const TEST_PASSWORD: &str = "StrongPassword123!";

fn test_jwt() -> JwtService {
    JwtService::new(TEST_JWT_SECRET, 3600).expect("test JWT secret should be valid")
}

/// Router with a lazy pool for endpoints that never touch the database.
fn router_without_database() -> Router {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy("postgres://test:test@127.0.0.1:1/unused")
        .expect("lazy pool URL should be valid");

    routes::create_router(AppState::with_jwt(pool, test_jwt()))
}

/// Connect to the dedicated test database and apply migrations.
async fn test_pool() -> PgPool {
    dotenvy::dotenv().ok();

    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set to run database-backed tests");

    let pool = db::create_pool(&database_url)
        .await
        .expect("test database should be reachable");

    db::run_migrations(&pool)
        .await
        .expect("test database migrations should succeed");

    pool
}

fn test_app(pool: &PgPool) -> Router {
    routes::create_router(AppState::with_jwt(pool.clone(), test_jwt()))
}

fn rate_limit_rule(max_requests: u32, window_secs: u64) -> RateLimitRule {
    RateLimitRule {
        max_requests,
        window_secs,
    }
}

fn auth_rate_limits(login: RateLimitRule, register: RateLimitRule) -> AuthRateLimitConfig {
    AuthRateLimitConfig { login, register }
}

fn test_state_with_config(
    pool: PgPool,
    rate_limits: AuthRateLimitConfig,
    argon2_max_concurrency: usize,
) -> AppState {
    AppState::with_config(pool, test_jwt(), rate_limits, argon2_max_concurrency)
}

fn test_state_without_database(rate_limits: AuthRateLimitConfig) -> AppState {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy("postgres://test:test@127.0.0.1:1/unused")
        .expect("lazy pool URL should be valid");

    test_state_with_config(pool, rate_limits, DEFAULT_ARGON2_MAX_CONCURRENCY)
}

fn test_app_with_config(pool: &PgPool, rate_limits: AuthRateLimitConfig) -> Router {
    routes::create_router(test_state_with_config(
        pool.clone(),
        rate_limits,
        DEFAULT_ARGON2_MAX_CONCURRENCY,
    ))
}

fn test_app_with_peer_ip(state: AppState, ip: [u8; 4]) -> Router {
    routes::create_router(state).layer(MockConnectInfo(SocketAddr::from((ip, 40000))))
}

async fn send_request_inner(
    app: Router,
    method: &str,
    uri: &str,
    auth_header: Option<&str>,
    payload: Option<Value>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);

    if let Some(value) = auth_header {
        builder = builder.header(header::AUTHORIZATION, value);
    }

    let body = match payload {
        Some(payload) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(payload.to_string())
        }
        None => Body::empty(),
    };

    app.oneshot(builder.body(body).expect("request should be valid"))
        .await
        .expect("router should respond")
}

async fn read_json_response(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    assert_eq!(content_type.as_deref(), Some("application/json"));

    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body should be readable");
    let json: Value = serde_json::from_slice(&body).expect("response should be valid JSON");

    (status, json)
}

async fn send_request_with_auth_header(
    app: Router,
    method: &str,
    uri: &str,
    auth_header: Option<&str>,
) -> (StatusCode, Value) {
    let response = send_request_inner(app, method, uri, auth_header, None).await;
    read_json_response(response).await
}

async fn send_json_with_auth_header(
    app: Router,
    method: &str,
    uri: &str,
    payload: Value,
    auth_header: Option<&str>,
) -> (StatusCode, Value) {
    let response = send_request_inner(app, method, uri, auth_header, Some(payload)).await;
    read_json_response(response).await
}

async fn send_request(app: Router, method: &str, uri: &str) -> (StatusCode, Value) {
    send_request_with_auth_header(app, method, uri, None).await
}

async fn send_request_with_token(
    app: Router,
    method: &str,
    uri: &str,
    token: &str,
) -> (StatusCode, Value) {
    let auth_header = format!("Bearer {token}");
    send_request_with_auth_header(app, method, uri, Some(&auth_header)).await
}

async fn send_json_request(
    app: Router,
    method: &str,
    uri: &str,
    payload: Value,
) -> (StatusCode, Value) {
    send_json_with_auth_header(app, method, uri, payload, None).await
}

async fn send_json_request_with_extra_headers(
    app: Router,
    method: &str,
    uri: &str,
    payload: Value,
    extra_headers: &[(&str, &str)],
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");

    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }

    app.oneshot(
        builder
            .body(Body::from(payload.to_string()))
            .expect("request should be valid"),
    )
    .await
    .expect("router should respond")
}

async fn send_json_request_with_token(
    app: Router,
    method: &str,
    uri: &str,
    payload: Value,
    token: &str,
) -> (StatusCode, Value) {
    let auth_header = format!("Bearer {token}");
    send_json_with_auth_header(app, method, uri, payload, Some(&auth_header)).await
}

/// Send a DELETE request and return the raw response details so tests can
/// verify that `204 No Content` really has no body and no content type.
async fn send_delete_with_auth_header(
    app: Router,
    uri: &str,
    auth_header: Option<&str>,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let response = send_request_inner(app, "DELETE", uri, auth_header, None).await;

    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body should be readable")
        .to_vec();

    (status, content_type, body)
}

async fn send_delete_request_with_token(
    app: Router,
    uri: &str,
    token: &str,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let auth_header = format!("Bearer {token}");
    send_delete_with_auth_header(app, uri, Some(&auth_header)).await
}

static EMAIL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generate a unique email per test invocation to isolate concurrent tests.
fn unique_email(prefix: &str) -> String {
    let counter = EMAIL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time should be after UNIX_EPOCH")
        .as_nanos();

    format!(
        "{prefix}-{}-{nanos}-{counter}@example.test",
        std::process::id()
    )
}

async fn register_user(
    app: &Router,
    name: &str,
    email: &str,
    password: &str,
) -> (StatusCode, Value) {
    send_json_request(
        app.clone(),
        "POST",
        "/api/v1/auth/register",
        json!({ "name": name, "email": email, "password": password }),
    )
    .await
}

async fn login_user(app: &Router, email: &str, password: &str) -> (StatusCode, Value) {
    send_json_request(
        app.clone(),
        "POST",
        "/api/v1/auth/login",
        json!({ "email": email, "password": password }),
    )
    .await
}

fn user_id(body: &Value) -> i64 {
    body["data"]["id"]
        .as_i64()
        .expect("response data should contain an integer id")
}

fn token_from_login(body: &Value) -> String {
    body["data"]["token"]
        .as_str()
        .expect("login response should contain a string token")
        .to_owned()
}

/// Register a normal user, log in, and return `(id, email, access_token)`.
async fn register_and_login(app: &Router, name: &str, prefix: &str) -> (i64, String, String) {
    let email = unique_email(prefix);
    let (status, registered) = register_user(app, name, &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED, "registration setup failed");
    let id = user_id(&registered);

    let (status, login) = login_user(app, &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "login setup failed");
    let token = token_from_login(&login);

    (id, email, token)
}

/// Create a real account, promote it with direct SQL, and return
/// `(id, token)`. The token was issued before promotion, proving that the
/// extractor loads the current role from the database rather than trusting
/// a role embedded in the token.
async fn create_admin(app: &Router, pool: &PgPool, prefix: &str) -> (i64, String) {
    let (id, _email, token) = register_and_login(app, "Admin User", prefix).await;
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("admin promotion should succeed");

    (id, token)
}

async fn create_user_as_admin(
    app: &Router,
    token: &str,
    name: &str,
    email: &str,
) -> (StatusCode, Value) {
    send_json_request_with_token(
        app.clone(),
        "POST",
        "/api/v1/users",
        json!({ "name": name, "email": email }),
        token,
    )
    .await
}

async fn cleanup_user(pool: &PgPool, id: i64) {
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("cleanup should succeed");
}

// --- Phase 1 endpoints -----------------------------------------------------

#[tokio::test]
async fn root_returns_api_information() {
    let (status, body) = send_request(router_without_database(), "GET", "/").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "success": true,
            "message": "Task Management API is running",
            "data": {
                "application": "task-management-api",
                "version": "0.1.0"
            }
        })
    );
}

#[tokio::test]
async fn unknown_route_returns_json_404() {
    let (status, body) = send_request(router_without_database(), "GET", "/does-not-exist").await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body,
        json!({
            "success": false,
            "message": "Route not found"
        })
    );
}

#[tokio::test]
async fn unsupported_method_is_rejected() {
    let response = router_without_database()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/health")
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

// --- Database and health check --------------------------------------------

#[tokio::test]
async fn database_connection_is_available() {
    let pool = test_pool().await;

    let value: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&pool)
        .await
        .expect("SELECT 1 should succeed");

    assert_eq!(value, 1);
    pool.close().await;
}

#[tokio::test]
async fn migrations_create_expected_schema() {
    let pool = test_pool().await;

    let applied_migrations: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE success = true")
            .fetch_one(&pool)
            .await
            .expect("migration history should be readable");
    assert!(applied_migrations >= 2);

    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM information_schema.tables
         WHERE table_schema = 'public'
           AND table_name IN ('users', 'tasks')",
    )
    .fetch_one(&pool)
    .await
    .expect("tables should be queryable");
    assert_eq!(tables, 2);

    let user_columns: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = 'users'
           AND column_name IN ('id', 'name', 'email', 'password_hash', 'created_at', 'updated_at')",
    )
    .fetch_one(&pool)
    .await
    .expect("users columns should be queryable");
    assert_eq!(user_columns, 6);

    let role_column_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = 'users'
              AND column_name = 'role'
              AND is_nullable = 'NO'
        )",
    )
    .fetch_one(&pool)
    .await
    .expect("role column should be queryable");
    assert!(role_column_exists);

    let role_check_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conrelid = 'users'::regclass
              AND contype = 'c'
              AND conname = 'users_role_check'
              AND pg_get_constraintdef(oid) LIKE '%admin%'
              AND pg_get_constraintdef(oid) LIKE '%user%'
        )",
    )
    .fetch_one(&pool)
    .await
    .expect("users constraints should be queryable");
    assert!(role_check_exists);

    let task_columns: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = 'tasks'
           AND column_name IN ('id', 'user_id', 'title', 'description', 'status', 'due_date', 'created_at', 'updated_at')",
    )
    .fetch_one(&pool)
    .await
    .expect("tasks columns should be queryable");
    assert_eq!(task_columns, 8);

    let email_is_unique: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conrelid = 'users'::regclass
              AND contype = 'u'
              AND pg_get_constraintdef(oid) LIKE '%(email)%'
        )",
    )
    .fetch_one(&pool)
    .await
    .expect("users constraints should be queryable");
    assert!(email_is_unique);

    let foreign_key_cascades: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conrelid = 'tasks'::regclass
              AND contype = 'f'
              AND pg_get_constraintdef(oid) LIKE '%REFERENCES users(id) ON DELETE CASCADE%'
        )",
    )
    .fetch_one(&pool)
    .await
    .expect("tasks foreign keys should be queryable");
    assert!(foreign_key_cascades);

    let status_check_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conrelid = 'tasks'::regclass
              AND conname = 'tasks_status_check'
              AND contype = 'c'
              AND pg_get_constraintdef(oid) LIKE '%pending%'
              AND pg_get_constraintdef(oid) LIKE '%in_progress%'
              AND pg_get_constraintdef(oid) LIKE '%completed%'
        )",
    )
    .fetch_one(&pool)
    .await
    .expect("tasks check constraints should be queryable");
    assert!(status_check_exists);

    let indexes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM pg_indexes
         WHERE schemaname = 'public'
           AND indexname IN ('idx_tasks_user_id', 'idx_tasks_user_id_status')",
    )
    .fetch_one(&pool)
    .await
    .expect("indexes should be queryable");
    assert_eq!(indexes, 2);

    pool.close().await;
}

#[tokio::test]
async fn role_column_defaults_to_user_and_rejects_invalid_values() {
    let pool = test_pool().await;
    let email = unique_email("role-default");

    let role: String = sqlx::query_scalar(
        "INSERT INTO users (name, email, password_hash)
         VALUES ($1, $2, $3)
         RETURNING role",
    )
    .bind("Role Default")
    .bind(&email)
    .bind(PLACEHOLDER_PASSWORD_HASH)
    .fetch_one(&pool)
    .await
    .expect("insert without role should use the default");

    assert_eq!(role, "user");

    let id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .expect("inserted row should exist");

    let invalid_update = sqlx::query("UPDATE users SET role = 'superadmin' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(
        invalid_update.is_err(),
        "database must reject unknown roles"
    );

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn health_returns_ok_when_database_is_available() {
    let pool = test_pool().await;
    let app = test_app(&pool);

    let (status, body) = send_request(app, "GET", "/health").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "success": true,
            "message": "Service is healthy"
        })
    );
    assert!(body.get("data").is_none());

    pool.close().await;
}

#[tokio::test]
async fn health_returns_503_when_database_is_unavailable() {
    let pool = test_pool().await;
    let app = test_app(&pool);

    // Closing the shared pool simulates a database outage deterministically.
    pool.close().await;

    let (status, body) = send_request(app, "GET", "/health").await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body,
        json!({
            "success": false,
            "message": "Service is unhealthy"
        })
    );
    assert!(body.get("data").is_none());
}

#[tokio::test]
async fn invalid_database_url_is_rejected() {
    let result = db::create_pool("not-a-valid-url").await;

    assert!(matches!(result, Err(db::DbError::InvalidConfig)));
}

// --- Phase 3: User CRUD (now protected by admin auth) ---------------------

#[tokio::test]
async fn create_user_returns_201_with_public_fields() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "create-admin").await;
    let email = unique_email("create");

    let (status, body) =
        create_user_as_admin(&app, &token, "  Alice Doe  ", &email.to_uppercase()).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "User created successfully");

    let data = body["data"].as_object().expect("data should be an object");
    assert_eq!(data["name"], "Alice Doe");
    assert_eq!(data["email"], email);
    assert_eq!(data["role"], "user");
    assert!(data["id"].as_i64().is_some());
    assert!(data["created_at"].as_str().is_some());
    assert!(data["updated_at"].as_str().is_some());
    assert!(!data.contains_key("password_hash"));

    let id = user_id(&body);
    cleanup_user(&pool, id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_user_rejects_empty_or_whitespace_name() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "blank-admin").await;

    for name in ["", "   ", "\t\n"] {
        let email = unique_email("blank-name");
        let (status, body) = create_user_as_admin(&app, &token, name, &email).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "name {name:?}");
        assert_eq!(body["success"], false);
        assert_eq!(body["message"], "Name is required");
        assert!(body.get("data").is_none());

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("count query should succeed");
        assert_eq!(count, 0);
    }

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_user_rejects_invalid_email() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "invalid-email-admin").await;

    let (status, body) = create_user_as_admin(&app, &token, "Budi", "not-an-email").await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "Email format is invalid");
    assert!(body.get("data").is_none());

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_user_rejects_duplicate_email() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "duplicate-admin").await;
    let email = unique_email("duplicate");

    let (status, first) = create_user_as_admin(&app, &token, "First User", &email).await;
    assert_eq!(status, StatusCode::CREATED);
    let first_id = user_id(&first);

    // Emails are normalized to lowercase, so an uppercase variant collides too.
    let (status, body) =
        create_user_as_admin(&app, &token, "Second User", &email.to_uppercase()).await;

    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "Email already exists");
    assert!(body.get("data").is_none());

    cleanup_user(&pool, first_id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn list_users_returns_public_users() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "list-admin").await;
    let first_email = unique_email("list-one");
    let second_email = unique_email("list-two");

    let (status, first) = create_user_as_admin(&app, &token, "List User One", &first_email).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, second) = create_user_as_admin(&app, &token, "List User Two", &second_email).await;
    assert_eq!(status, StatusCode::CREATED);
    let first_id = user_id(&first);
    let second_id = user_id(&second);

    let (status, body) = send_request_with_token(app, "GET", "/api/v1/users", &token).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    let users = body["data"].as_array().expect("data should be an array");

    let listed_first = users
        .iter()
        .find(|user| user["id"].as_i64() == Some(first_id))
        .expect("first user should be listed");
    assert_eq!(listed_first["name"], "List User One");
    assert_eq!(listed_first["email"], first_email);
    assert_eq!(listed_first["role"], "user");
    assert!(listed_first.get("password_hash").is_none());

    let listed_second = users
        .iter()
        .find(|user| user["id"].as_i64() == Some(second_id))
        .expect("second user should be listed");
    assert_eq!(listed_second["name"], "List User Two");
    assert_eq!(listed_second["email"], second_email);
    assert_eq!(listed_second["role"], "user");
    assert!(listed_second.get("password_hash").is_none());

    cleanup_user(&pool, first_id).await;
    cleanup_user(&pool, second_id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn get_user_by_id_returns_user() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "get-admin").await;
    let email = unique_email("get");
    let (status, created) = create_user_as_admin(&app, &token, "Get User", &email).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&created);

    let (status, body) =
        send_request_with_token(app, "GET", &format!("/api/v1/users/{id}"), &token).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["data"]["id"], id);
    assert_eq!(body["data"]["name"], "Get User");
    assert_eq!(body["data"]["email"], email);
    assert_eq!(body["data"]["role"], "user");
    assert!(body["data"].get("password_hash").is_none());

    cleanup_user(&pool, id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn get_user_returns_404_when_not_found() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "missing-admin").await;
    let missing_id = i64::MAX;

    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/users/{missing_id}"),
        &token,
    )
    .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "User not found");
    assert!(body.get("data").is_none());

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/users/{missing_id}"),
        json!({ "name": "Nobody", "email": unique_email("missing") }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "User not found");

    let (status, body) = send_request_with_token(
        app,
        "DELETE",
        &format!("/api/v1/users/{missing_id}"),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "User not found");

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn update_user_updates_name_and_email() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "update-admin").await;
    let original_email = unique_email("update-old");
    let new_email = unique_email("update-new");
    let (status, created) =
        create_user_as_admin(&app, &token, "Before Update", &original_email).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&created);
    let original_created_at = created["data"]["created_at"].clone();

    let (status, body) = send_json_request_with_token(
        app,
        "PUT",
        &format!("/api/v1/users/{id}"),
        json!({ "name": "  After Update  ", "email": new_email }),
        &token,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "User updated successfully");
    assert_eq!(body["data"]["id"], id);
    assert_eq!(body["data"]["name"], "After Update");
    assert_eq!(body["data"]["email"], new_email);
    assert_eq!(body["data"]["role"], "user");
    assert_eq!(body["data"]["created_at"], original_created_at);
    assert!(body["data"]["updated_at"].as_str().is_some());
    assert!(body["data"].get("password_hash").is_none());

    cleanup_user(&pool, id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn update_user_rejects_duplicate_email() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "update-dup-admin").await;
    let first_email = unique_email("update-dup-one");
    let second_email = unique_email("update-dup-two");
    let (status, first) = create_user_as_admin(&app, &token, "First", &first_email).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, second) = create_user_as_admin(&app, &token, "Second", &second_email).await;
    assert_eq!(status, StatusCode::CREATED);
    let first_id = user_id(&first);
    let second_id = user_id(&second);

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/users/{second_id}"),
        json!({ "name": "Second Renamed", "email": first_email }),
        &token,
    )
    .await;

    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "Email already exists");
    assert!(body.get("data").is_none());

    // The failed update must not change the existing row.
    let (status, body) =
        send_request_with_token(app, "GET", &format!("/api/v1/users/{second_id}"), &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["name"], "Second");
    assert_eq!(body["data"]["email"], second_email);

    cleanup_user(&pool, first_id).await;
    cleanup_user(&pool, second_id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn delete_user_returns_204_with_empty_body() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "delete-admin").await;
    let email = unique_email("delete");
    let (status, created) = create_user_as_admin(&app, &token, "Delete User", &email).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&created);

    let (status, content_type, body) =
        send_delete_request_with_token(app.clone(), &format!("/api/v1/users/{id}"), &token).await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(content_type, None);
    assert!(body.is_empty(), "204 response must not have a body");

    let (status, body) =
        send_request_with_token(app.clone(), "GET", &format!("/api/v1/users/{id}"), &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "User not found");

    let (status, _) =
        send_request_with_token(app, "DELETE", &format!("/api/v1/users/{id}"), &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn responses_never_expose_password_hash() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "secrets-admin").await;
    let email = unique_email("secrets");
    let updated_email = unique_email("secrets-updated");

    let (status, created) = create_user_as_admin(&app, &token, "Secret Check", &email).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&created);
    assert!(created.get("password_hash").is_none());
    assert!(created["data"].get("password_hash").is_none());
    assert!(!created.to_string().contains("password"));
    assert!(!created.to_string().contains(PLACEHOLDER_PASSWORD_HASH));

    let (status, list) = send_request_with_token(app.clone(), "GET", "/api/v1/users", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!list.to_string().contains("password_hash"));
    assert!(!list.to_string().contains(PLACEHOLDER_PASSWORD_HASH));

    let (status, detail) =
        send_request_with_token(app.clone(), "GET", &format!("/api/v1/users/{id}"), &token).await;
    assert_eq!(status, StatusCode::OK);
    assert!(detail["data"].get("password_hash").is_none());
    assert!(!detail.to_string().contains(PLACEHOLDER_PASSWORD_HASH));

    let (status, updated) = send_json_request_with_token(
        app,
        "PUT",
        &format!("/api/v1/users/{id}"),
        json!({ "name": "Secret Check Updated", "email": updated_email }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(updated["data"].get("password_hash").is_none());
    assert!(!updated.to_string().contains("password_hash"));
    assert!(!updated.to_string().contains(PLACEHOLDER_PASSWORD_HASH));

    // The database still has a non-usable placeholder, never a raw password.
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("stored password_hash should be readable");
    assert_eq!(stored_hash, PLACEHOLDER_PASSWORD_HASH);
    assert!(stored_hash.starts_with('!'));
    assert!(!stored_hash.starts_with("$argon2"));

    cleanup_user(&pool, id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_user_rejects_password_hash_field() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "mass-assignment-admin").await;
    let email = unique_email("mass-assignment");

    let (status, body) = send_json_request_with_token(
        app,
        "POST",
        "/api/v1/users",
        json!({
            "name": "Mass Assignment",
            "email": email,
            "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$fake$fake",
            "role": "admin"
        }),
        &token,
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "Invalid request body");
    assert!(body.get("data").is_none());

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(count, 0);

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn deleting_user_cascades_to_tasks() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "cascade-admin").await;
    let email = unique_email("cascade");
    let (status, created) = create_user_as_admin(&app, &token, "Cascade User", &email).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&created);

    sqlx::query("INSERT INTO tasks (user_id, title) VALUES ($1, $2)")
        .bind(id)
        .bind("Cascade task")
        .execute(&pool)
        .await
        .expect("task insert should succeed");

    let tasks_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE user_id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("task count should succeed");
    assert_eq!(tasks_before, 1);

    let (status, content_type, body) =
        send_delete_request_with_token(app, &format!("/api/v1/users/{id}"), &token).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(content_type, None);
    assert!(body.is_empty());

    let tasks_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE user_id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("task count should succeed");
    assert_eq!(tasks_after, 0, "tasks must be removed by ON DELETE CASCADE");

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_user_rejects_too_long_inputs() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "long-admin").await;

    let long_name = "a".repeat(256);
    let name_email = unique_email("long-name");
    let (status, body) = create_user_as_admin(&app, &token, &long_name, &name_email).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Name must not exceed 255 characters");

    let long_email = format!("{}@example.com", "a".repeat(245));
    let (status, body) = create_user_as_admin(&app, &token, "Valid Name", &long_email).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Email must not exceed 255 characters");

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn invalid_user_id_returns_400() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, token) = create_admin(&app, &pool, "invalid-id-admin").await;

    let (status, body) =
        send_request_with_token(app, "GET", "/api/v1/users/not-a-number", &token).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "Invalid user id");
    assert!(body.get("data").is_none());

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

// --- Phase 4: Registration ------------------------------------------------

#[tokio::test]
async fn register_creates_user_with_argon2_hash_and_safe_response() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let email = unique_email("register");

    let (status, body) =
        register_user(&app, "  Noval  ", &email.to_uppercase(), TEST_PASSWORD).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "User registered successfully");
    assert_eq!(body["data"]["name"], "Noval");
    assert_eq!(body["data"]["email"], email);
    assert_eq!(body["data"]["role"], "user");
    assert!(body["data"].get("password_hash").is_none());
    assert!(!body.to_string().contains("password"));
    assert!(!body.to_string().contains(TEST_PASSWORD));

    let id = user_id(&body);
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("stored hash should be readable");
    assert!(stored_hash.starts_with("$argon2id$v=19$"));
    assert_ne!(stored_hash, TEST_PASSWORD);

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn register_hashes_same_password_with_unique_salts() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let first_email = unique_email("salt-one");
    let second_email = unique_email("salt-two");

    let (status, first) = register_user(&app, "Salt One", &first_email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, second) = register_user(&app, "Salt Two", &second_email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let first_id = user_id(&first);
    let second_id = user_id(&second);

    let first_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(first_id)
        .fetch_one(&pool)
        .await
        .expect("first hash should exist");
    let second_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(second_id)
        .fetch_one(&pool)
        .await
        .expect("second hash should exist");

    assert_ne!(
        first_hash, second_hash,
        "random salts must make hashes differ"
    );
    assert!(first_hash.starts_with("$argon2id$"));
    assert!(second_hash.starts_with("$argon2id$"));

    cleanup_user(&pool, first_id).await;
    cleanup_user(&pool, second_id).await;
    pool.close().await;
}

#[tokio::test]
async fn register_rejects_duplicate_email() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let email = unique_email("register-dup");

    let (status, first) = register_user(&app, "First Registered", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&first);

    let (status, body) = register_user(
        &app,
        "Second Registered",
        &email.to_uppercase(),
        TEST_PASSWORD,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "Email already exists");
    assert!(body.get("data").is_none());

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn register_rejects_invalid_email_and_weak_passwords() {
    let pool = test_pool().await;
    let app = test_app(&pool);

    let (status, body) = register_user(&app, "Bad Email", "not-an-email", TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Email format is invalid");

    for password in [
        "",
        "Short1!",
        "alllowercase123!",
        "ALLUPPERCASE123!",
        "NoDigitsHere!!",
        "NoSpecialChars123",
    ] {
        let email = unique_email("weak-password");
        let (status, body) = register_user(&app, "Weak Password", &email, password).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "password {password:?} should be rejected"
        );
        assert_eq!(body["success"], false);

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("count query should succeed");
        assert_eq!(count, 0);
    }

    pool.close().await;
}

#[tokio::test]
async fn register_rejects_client_supplied_role_and_password_hash() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let role_email = unique_email("role-inject");
    let hash_email = unique_email("hash-inject");

    let (status, body) = send_json_request(
        app.clone(),
        "POST",
        "/api/v1/auth/register",
        json!({
            "name": "Role Injection",
            "email": role_email,
            "password": TEST_PASSWORD,
            "role": "admin"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let (status, body) = send_json_request(
        app,
        "POST",
        "/api/v1/auth/register",
        json!({
            "name": "Hash Injection",
            "email": hash_email,
            "password": TEST_PASSWORD,
            "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$fake$fake"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    for email in [role_email, hash_email] {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .expect("count query should succeed");
        assert_eq!(count, 0);
    }

    pool.close().await;
}

// --- Phase 4: Login -------------------------------------------------------

#[tokio::test]
async fn login_returns_bearer_token_and_safe_user() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let email = unique_email("login");
    let (status, registered) = register_user(&app, "Login User", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&registered);

    let (status, body) = login_user(&app, &email.to_uppercase(), TEST_PASSWORD).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "Login successful");
    assert!(
        body["data"]["token"]
            .as_str()
            .is_some_and(|t| !t.is_empty())
    );
    assert_eq!(body["data"]["token_type"], "Bearer");
    assert_eq!(body["data"]["expires_in"], 3600);
    assert_eq!(body["data"]["user"]["id"], id);
    assert_eq!(body["data"]["user"]["name"], "Login User");
    assert_eq!(body["data"]["user"]["email"], email);
    assert_eq!(body["data"]["user"]["role"], "user");
    assert!(!body.to_string().contains("password_hash"));
    assert!(!body.to_string().contains(TEST_PASSWORD));

    let token = token_from_login(&body);
    let (status, me) = send_request_with_token(app, "GET", "/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["data"]["id"], id);

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn login_rejects_wrong_password_and_unknown_email_generically() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let email = unique_email("login-fail");
    let (status, registered) = register_user(&app, "Login Fail", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&registered);

    let (wrong_status, wrong_body) = login_user(&app, &email, "WrongPassword123!").await;
    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_body["success"], false);
    assert_eq!(wrong_body["message"], "Invalid email or password");
    assert!(wrong_body.get("data").is_none());

    let unknown_email = unique_email("unknown-login");
    let (unknown_status, unknown_body) = login_user(&app, &unknown_email, TEST_PASSWORD).await;
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        unknown_body, wrong_body,
        "responses must not reveal account existence"
    );

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn placeholder_account_cannot_login() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, admin_token) = create_admin(&app, &pool, "placeholder-admin").await;
    let email = unique_email("placeholder");

    let (status, created) = create_user_as_admin(&app, &admin_token, "Placeholder", &email).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&created);

    let (status, body) = login_user(&app, &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid email or password");

    cleanup_user(&pool, id).await;
    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

#[tokio::test]
async fn login_rejects_unknown_fields_and_empty_password() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let email = unique_email("login-validation");
    let (status, registered) = register_user(&app, "Login Validation", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&registered);

    let (status, body) = send_json_request(
        app.clone(),
        "POST",
        "/api/v1/auth/login",
        json!({ "email": email, "password": TEST_PASSWORD, "role": "admin" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let (status, body) = send_json_request(
        app.clone(),
        "POST",
        "/api/v1/auth/login",
        json!({ "email": email, "password": "" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Password is required");

    let (status, body) = send_json_request(
        app,
        "POST",
        "/api/v1/auth/login",
        json!({ "email": "not-an-email", "password": TEST_PASSWORD }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Email format is invalid");

    cleanup_user(&pool, id).await;
    pool.close().await;
}

// --- Phase 4: JWT extractor and current user ------------------------------

#[tokio::test]
async fn protected_endpoints_require_a_token() {
    let pool = test_pool().await;
    let app = test_app(&pool);

    for (method, uri) in [
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/users"),
        ("POST", "/api/v1/users"),
        ("GET", "/api/v1/users/1"),
        ("DELETE", "/api/v1/users/1"),
    ] {
        let (status, body) = send_request(app.clone(), method, uri).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert_eq!(body["success"], false);
        assert_eq!(body["message"], "Authentication required");
        assert!(body.get("data").is_none());
    }

    pool.close().await;
}

#[tokio::test]
async fn malformed_authorization_headers_are_rejected() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (id, _email, _token) = register_and_login(&app, "Header User", "header-user").await;

    for (header_value, expected_message) in [
        ("Token abc.def.ghi", "Invalid authorization header"),
        ("Bearer", "Invalid authorization header"),
        ("Bearer ", "Invalid authorization header"),
        ("Bearer one two", "Invalid authorization header"),
        ("Basic dXNlcjpwYXNz", "Invalid authorization header"),
        ("Bearer not-a-jwt", "Invalid or expired token"),
    ] {
        let (status, body) = send_request_with_auth_header(
            app.clone(),
            "GET",
            "/api/v1/auth/me",
            Some(header_value),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "header {header_value:?}");
        assert_eq!(body["message"], expected_message, "header {header_value:?}");
    }

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn invalid_tampered_and_wrong_secret_tokens_are_rejected() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (id, _email, token) = register_and_login(&app, "Token User", "token-user").await;

    let mut tampered = token.clone().into_bytes();
    let last = tampered.last_mut().expect("token must not be empty");
    *last = if *last == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(tampered).expect("still utf8");

    let (status, body) =
        send_request_with_token(app.clone(), "GET", "/api/v1/auth/me", &tampered).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid or expired token");

    let wrong_secret_service = JwtService::new(OTHER_JWT_SECRET, 3600).expect("secret valid");
    let wrong_secret_token = wrong_secret_service
        .issue_token(id)
        .expect("token generation works");
    let (status, body) =
        send_request_with_token(app.clone(), "GET", "/api/v1/auth/me", &wrong_secret_token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid or expired token");

    let nonexistent_token = test_jwt()
        .issue_token(i64::MAX)
        .expect("token generation works");
    let (status, body) =
        send_request_with_token(app, "GET", "/api/v1/auth/me", &nonexistent_token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid or expired token");

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn validly_signed_tokens_with_wrong_issuer_or_audience_are_rejected() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (id, _email, _token) =
        register_and_login(&app, "Wrong Claims User", "wrong-claims-user").await;

    let now = usize::try_from(Utc::now().timestamp()).expect("timestamp should be positive");
    let key = EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).expect("test key valid");
    let tokens = [
        Claims {
            sub: id.to_string(),
            exp: now + 3600,
            iat: now,
            iss: "untrusted-issuer".to_string(),
            aud: JWT_AUDIENCE.to_string(),
        },
        Claims {
            sub: id.to_string(),
            exp: now + 3600,
            iat: now,
            iss: JWT_ISSUER.to_string(),
            aud: "untrusted-audience".to_string(),
        },
    ];

    for claims in tokens {
        let token = encode(&Header::new(Algorithm::HS256), &claims, &key)
            .expect("test token generation should work");
        let (status, body) =
            send_request_with_token(app.clone(), "GET", "/api/v1/auth/me", &token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["message"], "Invalid or expired token");
    }

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn expired_tokens_are_rejected() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (id, _email, _token) = register_and_login(&app, "Expired User", "expired-user").await;

    let now = usize::try_from(Utc::now().timestamp()).expect("timestamp should be positive");
    let expired_token = test_jwt()
        .issue_token_at(id, now - 7200, now - 3600)
        .expect("expired token can be generated");

    let (status, body) =
        send_request_with_token(app, "GET", "/api/v1/auth/me", &expired_token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid or expired token");

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn me_returns_current_account_with_valid_token() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (id, email, token) = register_and_login(&app, "Current User", "current-user").await;

    let (status, body) = send_request_with_token(app, "GET", "/api/v1/auth/me", &token).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "Authenticated user");
    assert_eq!(body["data"]["id"], id);
    assert_eq!(body["data"]["name"], "Current User");
    assert_eq!(body["data"]["email"], email);
    assert_eq!(body["data"]["role"], "user");
    assert!(body["data"].get("password_hash").is_none());

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn deleted_account_token_is_rejected() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (id, _email, token) = register_and_login(&app, "Deleted User", "deleted-user").await;

    let (status, content_type, body) =
        send_delete_request_with_token(app.clone(), &format!("/api/v1/users/{id}"), &token).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(content_type, None);
    assert!(body.is_empty());

    let (status, body) =
        send_request_with_token(app.clone(), "GET", "/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid or expired token");

    let (status, body) =
        send_request_with_token(app.clone(), "GET", &format!("/api/v1/users/{id}"), &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid or expired token");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(count, 0);

    pool.close().await;
}

// --- Phase 4: Authorization ----------------------------------------------

#[tokio::test]
async fn regular_user_can_read_and_update_own_account_but_not_role() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (id, _email, token) = register_and_login(&app, "Own Account", "own-account").await;
    let new_email = unique_email("own-updated");

    let (status, body) =
        send_request_with_token(app.clone(), "GET", &format!("/api/v1/users/{id}"), &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["id"], id);
    assert_eq!(body["data"]["role"], "user");
    assert!(body["data"].get("password_hash").is_none());

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/users/{id}"),
        json!({ "name": "Own Updated", "email": new_email }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["name"], "Own Updated");
    assert_eq!(body["data"]["email"], new_email);
    assert_eq!(body["data"]["role"], "user");

    // Attempting to include a role field is rejected; role stays `user`.
    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/users/{id}"),
        json!({ "name": "Hacker", "email": new_email, "role": "admin" }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("role should be readable");
    assert_eq!(role, "user");

    let (status, body) = send_request_with_token(app, "GET", "/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["name"], "Own Updated");
    assert_eq!(body["data"]["email"], new_email);
    assert_eq!(body["data"]["role"], "user");

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn regular_user_cannot_access_other_accounts_or_list_users() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (actor_id, _email, token) = register_and_login(&app, "Regular User", "regular-user").await;
    let other_email = unique_email("other-user");
    let (status, other) = register_user(&app, "Other User", &other_email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let other_id = user_id(&other);

    let (status, body) = send_request_with_token(app.clone(), "GET", "/api/v1/users", &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["message"], "Admin privileges required");

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "POST",
        "/api/v1/users",
        json!({ "name": "Forbidden Create", "email": unique_email("forbidden-create") }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["message"], "Admin privileges required");

    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/users/{other_id}"),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body["message"],
        "You do not have permission to access this account"
    );

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/users/{other_id}"),
        json!({ "name": "Changed", "email": unique_email("forbidden-update") }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body["message"],
        "You do not have permission to access this account"
    );

    let (status, _, _) =
        send_delete_request_with_token(app.clone(), &format!("/api/v1/users/{other_id}"), &token)
            .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let other_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE id = $1")
        .bind(other_id)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(
        other_count, 1,
        "forbidden requests must not modify the other user"
    );

    cleanup_user(&pool, actor_id).await;
    cleanup_user(&pool, other_id).await;
    pool.close().await;
}

#[tokio::test]
async fn admin_can_list_create_and_manage_users() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, admin_token) = create_admin(&app, &pool, "manage-admin").await;
    let email = unique_email("managed-user");
    let updated_email = unique_email("managed-updated");

    let (status, created) = create_user_as_admin(&app, &admin_token, "Managed User", &email).await;
    assert_eq!(status, StatusCode::CREATED);
    let target_id = user_id(&created);
    assert_eq!(created["data"]["role"], "user");

    let (status, list) =
        send_request_with_token(app.clone(), "GET", "/api/v1/users", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    let users = list["data"].as_array().expect("data should be an array");
    assert!(
        users
            .iter()
            .any(|user| user["id"].as_i64() == Some(target_id)),
        "admin list should include the managed user"
    );
    assert!(
        users
            .iter()
            .any(|user| user["id"].as_i64() == Some(admin_id)),
        "admin list should include the admin account"
    );

    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/users/{target_id}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["id"], target_id);

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/users/{target_id}"),
        json!({ "name": "Managed Updated", "email": updated_email }),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["name"], "Managed Updated");
    assert_eq!(body["data"]["email"], updated_email);
    assert_eq!(body["data"]["role"], "user");

    let (status, content_type, body) = send_delete_request_with_token(
        app.clone(),
        &format!("/api/v1/users/{target_id}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(content_type, None);
    assert!(body.is_empty());

    let (status, _) = send_request_with_token(
        app,
        "GET",
        &format!("/api/v1/users/{target_id}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    cleanup_user(&pool, admin_id).await;
    pool.close().await;
}

// --- Phase 5: Task CRUD ---------------------------------------------------

async fn create_task_as(app: &Router, token: &str, payload: Value) -> (StatusCode, Value) {
    send_json_request_with_token(app.clone(), "POST", "/api/v1/tasks", payload, token).await
}

fn task_id(body: &Value) -> i64 {
    body["data"]["id"]
        .as_i64()
        .expect("response data should contain an integer task id")
}

#[tokio::test]
async fn task_endpoints_require_authentication() {
    let pool = test_pool().await;
    let app = test_app(&pool);

    for (method, uri) in [
        ("GET", "/api/v1/tasks"),
        ("POST", "/api/v1/tasks"),
        ("GET", "/api/v1/tasks/1"),
        ("PUT", "/api/v1/tasks/1"),
        ("DELETE", "/api/v1/tasks/1"),
    ] {
        let (status, body) = send_request(app.clone(), method, uri).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert_eq!(body["success"], false);
        assert_eq!(body["message"], "Authentication required");
    }

    pool.close().await;
}

#[tokio::test]
async fn create_task_successfully_with_defaults_and_trimming() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (actor_id, _email, token) =
        register_and_login(&app, "Task Owner", "task-create-owner").await;

    let (status, body) = create_task_as(
        &app,
        &token,
        json!({
            "title": "  Write report  ",
            "description": "  Finish Phase 5 docs  "
        }),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "Task created successfully");
    assert_eq!(body["data"]["user_id"], actor_id);
    assert_eq!(body["data"]["title"], "Write report");
    assert_eq!(body["data"]["description"], "Finish Phase 5 docs");
    assert_eq!(body["data"]["status"], "pending");
    assert_eq!(body["data"]["due_date"], Value::Null);
    assert!(body["data"]["id"].as_i64().is_some());
    assert!(body["data"]["created_at"].as_str().is_some());
    assert!(body["data"]["updated_at"].as_str().is_some());

    let id = task_id(&body);
    let stored: (i64, String, String) =
        sqlx::query_as("SELECT user_id, title, status FROM tasks WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("created task should exist");
    assert_eq!(stored.0, actor_id);
    assert_eq!(stored.1, "Write report");
    assert_eq!(stored.2, "pending");

    cleanup_user(&pool, actor_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_task_accepts_explicit_fields() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (actor_id, _email, token) =
        register_and_login(&app, "Explicit Owner", "task-create-explicit").await;

    let (status, body) = create_task_as(
        &app,
        &token,
        json!({
            "title": "Ship feature",
            "description": "  with details  ",
            "status": "in_progress",
            "due_date": "2030-01-15T10:30:00Z"
        }),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["data"]["title"], "Ship feature");
    assert_eq!(body["data"]["description"], "with details");
    assert_eq!(body["data"]["status"], "in_progress");
    assert_eq!(body["data"]["due_date"], "2030-01-15T10:30:00Z");
    assert_eq!(body["data"]["user_id"], actor_id);

    cleanup_user(&pool, actor_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_task_validates_title_status_and_description() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (actor_id, _email, token) =
        register_and_login(&app, "Validation Owner", "task-create-validation").await;

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "POST",
        "/api/v1/tasks",
        json!({ "description": "missing title" }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let (status, body) = create_task_as(&app, &token, json!({ "title": "   " })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Title is required");

    let long_title = "a".repeat(256);
    let (status, body) = create_task_as(&app, &token, json!({ "title": long_title })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Title must not exceed 255 characters");

    let long_description = "d".repeat(5001);
    let (status, body) = create_task_as(
        &app,
        &token,
        json!({ "title": "Valid", "description": long_description }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["message"],
        "Description must not exceed 5000 characters"
    );

    let (status, body) = create_task_as(
        &app,
        &token,
        json!({ "title": "Bad status", "status": "archived" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let (status, body) = create_task_as(
        &app,
        &token,
        json!({ "title": "Bad date", "due_date": "not-a-timestamp" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE user_id = $1")
        .bind(actor_id)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(count, 0);

    cleanup_user(&pool, actor_id).await;
    pool.close().await;
}

#[tokio::test]
async fn create_task_rejects_client_supplied_protected_fields() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (actor_id, _email, token) =
        register_and_login(&app, "Protected Owner", "task-protected").await;
    let (other_id, _other_email, _other_token) =
        register_and_login(&app, "Other Owner", "task-protected-other").await;

    for payload in [
        json!({ "title": "Injected user", "user_id": other_id }),
        json!({ "title": "Injected id", "id": 123 }),
        json!({ "title": "Injected created", "created_at": "2020-01-01T00:00:00Z" }),
        json!({ "title": "Injected updated", "updated_at": "2020-01-01T00:00:00Z" }),
    ] {
        let (status, body) = create_task_as(&app, &token, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], "Invalid request body");
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE user_id = $1")
        .bind(actor_id)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(count, 0);

    cleanup_user(&pool, actor_id).await;
    cleanup_user(&pool, other_id).await;
    pool.close().await;
}

#[tokio::test]
async fn list_tasks_returns_only_own_tasks_and_empty_array_when_none() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, owner_token) =
        register_and_login(&app, "List Owner", "task-list-owner").await;
    let (other_id, _other_email, other_token) =
        register_and_login(&app, "List Other", "task-list-other").await;

    let (status, body) =
        send_request_with_token(app.clone(), "GET", "/api/v1/tasks", &owner_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 1,
            "per_page": 10,
            "total_items": 0,
            "total_pages": 0
        })
    );

    let (status, first) =
        create_task_as(&app, &owner_token, json!({ "title": "Owner Task One" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let first_id = task_id(&first);

    let (status, second) = create_task_as(
        &app,
        &owner_token,
        json!({ "title": "Owner Task Two", "status": "completed" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let second_id = task_id(&second);

    let (status, other_task) =
        create_task_as(&app, &other_token, json!({ "title": "Other Secret Task" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let other_task_id = task_id(&other_task);

    let (status, body) =
        send_request_with_token(app.clone(), "GET", "/api/v1/tasks", &owner_token).await;
    assert_eq!(status, StatusCode::OK);
    let tasks = body["data"]["items"]
        .as_array()
        .expect("items should be an array");
    assert_eq!(tasks.len(), 2);
    assert!(tasks.iter().all(|task| task["user_id"] == owner_id));
    let ids: Vec<i64> = tasks
        .iter()
        .map(|task| task["id"].as_i64().expect("id should be integer"))
        .collect();
    assert_eq!(ids, vec![second_id, first_id]);
    assert!(!ids.contains(&other_task_id));
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 1,
            "per_page": 10,
            "total_items": 2,
            "total_pages": 1
        })
    );

    let (status, other_body) =
        send_request_with_token(app, "GET", "/api/v1/tasks", &other_token).await;
    assert_eq!(status, StatusCode::OK);
    let other_tasks = other_body["data"]["items"]
        .as_array()
        .expect("items should be an array");
    assert_eq!(other_tasks.len(), 1);
    assert_eq!(other_tasks[0]["id"], other_task_id);

    cleanup_user(&pool, owner_id).await;
    cleanup_user(&pool, other_id).await;
    pool.close().await;
}

#[tokio::test]
async fn get_task_detail_returns_own_and_hides_others_as_404() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, owner_token) =
        register_and_login(&app, "Get Owner", "task-get-owner").await;
    let (other_id, _other_email, other_token) =
        register_and_login(&app, "Get Other", "task-get-other").await;

    let (status, created) = create_task_as(
        &app,
        &owner_token,
        json!({ "title": "Own Detail", "status": "pending" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = task_id(&created);

    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/tasks/{id}"),
        &owner_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Task retrieved successfully");
    assert_eq!(body["data"]["id"], id);
    assert_eq!(body["data"]["title"], "Own Detail");
    assert_eq!(body["data"]["user_id"], owner_id);

    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/tasks/{id}"),
        &other_token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["success"], false);
    assert_eq!(body["message"], "Task not found");
    assert!(body.get("data").is_none());

    let missing_id = i64::MAX;
    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/tasks/{missing_id}"),
        &owner_token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "Task not found");

    let (status, body) =
        send_request_with_token(app, "GET", "/api/v1/tasks/not-a-number", &owner_token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid task id");

    cleanup_user(&pool, owner_id).await;
    cleanup_user(&pool, other_id).await;
    pool.close().await;
}

#[tokio::test]
async fn update_own_task_updates_fields_and_can_clear_optional_fields() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Update Owner", "task-update-owner").await;

    let (status, created) = create_task_as(
        &app,
        &token,
        json!({
            "title": "Before",
            "description": "Before description",
            "due_date": "2030-01-15T10:30:00Z"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = task_id(&created);
    let original_created_at = created["data"]["created_at"].clone();

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({
            "title": "  After  ",
            "description": "  After description  ",
            "status": "completed",
            "due_date": "2031-02-20T08:00:00Z"
        }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Task updated successfully");
    assert_eq!(body["data"]["id"], id);
    assert_eq!(body["data"]["user_id"], owner_id);
    assert_eq!(body["data"]["title"], "After");
    assert_eq!(body["data"]["description"], "After description");
    assert_eq!(body["data"]["status"], "completed");
    assert_eq!(body["data"]["due_date"], "2031-02-20T08:00:00Z");
    assert_eq!(body["data"]["created_at"], original_created_at);

    // Omitted fields are preserved; explicit null clears optional fields.
    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({ "description": null, "due_date": null }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["title"], "After");
    assert_eq!(body["data"]["status"], "completed");
    assert_eq!(body["data"]["description"], Value::Null);
    assert_eq!(body["data"]["due_date"], Value::Null);

    // Partial update of status only keeps the title.
    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({ "status": "pending" }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["title"], "After");
    assert_eq!(body["data"]["status"], "pending");

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn update_task_validates_input_and_rejects_protected_fields() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Update Validate", "task-update-validate").await;

    let (status, created) = create_task_as(&app, &token, json!({ "title": "Original" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = task_id(&created);

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({ "status": "invalid_status" }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({ "title": "   " }),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Title is required");

    for payload in [
        json!({ "title": "X", "user_id": 999 }),
        json!({ "title": "X", "id": 999 }),
        json!({ "title": "X", "created_at": "2020-01-01T00:00:00Z" }),
        json!({ "title": "X", "unknown": true }),
    ] {
        let (status, body) = send_json_request_with_token(
            app.clone(),
            "PUT",
            &format!("/api/v1/tasks/{id}"),
            payload,
            &token,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], "Invalid request body");
    }

    let (status, body) =
        send_request_with_token(app, "GET", &format!("/api/v1/tasks/{id}"), &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["title"], "Original");
    assert_eq!(body["data"]["status"], "pending");

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn update_other_users_task_returns_404_without_modification() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, owner_token) =
        register_and_login(&app, "Update Victim", "task-update-victim").await;
    let (other_id, _other_email, other_token) =
        register_and_login(&app, "Update Attacker", "task-update-attacker").await;

    let (status, created) = create_task_as(
        &app,
        &owner_token,
        json!({ "title": "Victim Task", "status": "pending" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = task_id(&created);

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({ "title": "Hacked", "status": "completed" }),
        &other_token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "Task not found");

    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/tasks/{id}"),
        &owner_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["title"], "Victim Task");
    assert_eq!(body["data"]["status"], "pending");

    let (status, body) = send_json_request_with_token(
        app,
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({ "title": "Valid Attacker Update" }),
        &other_token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "Task not found");

    cleanup_user(&pool, owner_id).await;
    cleanup_user(&pool, other_id).await;
    pool.close().await;
}

#[tokio::test]
async fn delete_own_task_returns_204_and_task_is_gone() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Delete Owner", "task-delete-owner").await;

    let (status, created) = create_task_as(&app, &token, json!({ "title": "To Delete" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = task_id(&created);

    let (status, content_type, body) =
        send_delete_request_with_token(app.clone(), &format!("/api/v1/tasks/{id}"), &token).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(content_type, None);
    assert!(body.is_empty());

    let (status, body) =
        send_request_with_token(app.clone(), "GET", &format!("/api/v1/tasks/{id}"), &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "Task not found");

    let (status, _) = send_request_with_token(
        app.clone(),
        "DELETE",
        &format!("/api/v1/tasks/{id}"),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = send_request_with_token(app, "GET", "/api/v1/tasks", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));
    assert_eq!(body["data"]["pagination"]["total_items"], 0);

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(count, 0);

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn delete_other_users_task_returns_404_and_keeps_task() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, owner_token) =
        register_and_login(&app, "Delete Victim", "task-delete-victim").await;
    let (other_id, _other_email, other_token) =
        register_and_login(&app, "Delete Attacker", "task-delete-attacker").await;

    let (status, created) = create_task_as(&app, &owner_token, json!({ "title": "Keep Me" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = task_id(&created);

    let (status, content_type, body) = send_delete_with_auth_header(
        app.clone(),
        &format!("/api/v1/tasks/{id}"),
        Some(&format!("Bearer {other_token}")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    let json: Value = serde_json::from_slice(&body).expect("error body should be JSON");
    assert_eq!(json["message"], "Task not found");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(count, 1);

    let (status, _) =
        send_request_with_token(app, "GET", &format!("/api/v1/tasks/{id}"), &owner_token).await;
    assert_eq!(status, StatusCode::OK);

    cleanup_user(&pool, owner_id).await;
    cleanup_user(&pool, other_id).await;
    pool.close().await;
}

#[tokio::test]
async fn admin_does_not_bypass_task_ownership() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (admin_id, admin_token) = create_admin(&app, &pool, "task-admin").await;
    let (owner_id, _email, owner_token) =
        register_and_login(&app, "Task Owner", "task-admin-owner").await;

    let (status, created) =
        create_task_as(&app, &owner_token, json!({ "title": "Owner Only Task" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = task_id(&created);

    let (status, body) =
        send_request_with_token(app.clone(), "GET", "/api/v1/tasks", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));

    let (status, body) = send_request_with_token(
        app.clone(),
        "GET",
        &format!("/api/v1/tasks/{id}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "Task not found");

    let (status, body) = send_json_request_with_token(
        app.clone(),
        "PUT",
        &format!("/api/v1/tasks/{id}"),
        json!({ "title": "Admin Changed" }),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["message"], "Task not found");

    let (status, _, _) = send_delete_with_auth_header(
        app.clone(),
        &format!("/api/v1/tasks/{id}"),
        Some(&format!("Bearer {admin_token}")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) =
        send_request_with_token(app, "GET", &format!("/api/v1/tasks/{id}"), &owner_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["title"], "Owner Only Task");

    cleanup_user(&pool, admin_id).await;
    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

// --- Phase 6: Task filtering, sorting, and pagination ---------------------

async fn list_tasks_with_query(app: &Router, token: &str, query: &str) -> (StatusCode, Value) {
    let uri = if query.is_empty() {
        "/api/v1/tasks".to_string()
    } else {
        format!("/api/v1/tasks?{query}")
    };
    send_request_with_token(app.clone(), "GET", &uri, token).await
}

fn item_ids(body: &Value) -> Vec<i64> {
    body["data"]["items"]
        .as_array()
        .expect("items should be an array")
        .iter()
        .map(|task| task["id"].as_i64().expect("task id should be integer"))
        .collect()
}

fn item_titles(body: &Value) -> Vec<String> {
    body["data"]["items"]
        .as_array()
        .expect("items should be an array")
        .iter()
        .map(|task| {
            task["title"]
                .as_str()
                .expect("task title should be string")
                .to_owned()
        })
        .collect()
}

async fn create_task_with_due_date(
    app: &Router,
    token: &str,
    title: &str,
    status: &str,
    due_date: Option<&str>,
) -> i64 {
    let mut payload = json!({ "title": title, "status": status });
    if let Some(due_date) = due_date {
        payload["due_date"] = json!(due_date);
    }
    let (status, body) = create_task_as(app, token, payload).await;
    assert_eq!(status, StatusCode::CREATED, "task setup failed: {body}");
    task_id(&body)
}

async fn set_task_timestamps(pool: &PgPool, id: i64, created_at: &str, updated_at: &str) {
    let created_at: chrono::DateTime<Utc> = created_at.parse().expect("valid created_at");
    let updated_at: chrono::DateTime<Utc> = updated_at.parse().expect("valid updated_at");
    sqlx::query("UPDATE tasks SET created_at = $1, updated_at = $2 WHERE id = $3")
        .bind(created_at)
        .bind(updated_at)
        .bind(id)
        .execute(pool)
        .await
        .expect("timestamp update should succeed");
}

#[tokio::test]
async fn task_list_pagination_defaults_custom_pages_and_beyond_end() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Pagination Owner", "task-page-owner").await;

    for index in 1..=5 {
        let (status, _) = create_task_as(
            &app,
            &token,
            json!({ "title": format!("Pagination Task {index}") }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    let (status, body) = list_tasks_with_query(&app, &token, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Tasks retrieved successfully");
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 5);
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 1,
            "per_page": 10,
            "total_items": 5,
            "total_pages": 1
        })
    );

    let (status, body) = list_tasks_with_query(&app, &token, "page=2&per_page=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 2,
            "per_page": 2,
            "total_items": 5,
            "total_pages": 3
        })
    );

    let (status, body) = list_tasks_with_query(&app, &token, "page=3&per_page=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["data"]["pagination"]["total_pages"], 3);

    let (status, body) = list_tasks_with_query(&app, &token, "page=4&per_page=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 4,
            "per_page": 2,
            "total_items": 5,
            "total_pages": 3
        })
    );

    let (status, body) = list_tasks_with_query(&app, &token, "per_page=100").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 5);
    assert_eq!(body["data"]["pagination"]["per_page"], 100);

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_pagination_rejects_invalid_values_and_overflow() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Invalid Page Owner", "task-page-invalid").await;

    for invalid in ["0", "-1", "abc", "1.5", ""] {
        let (status, body) = list_tasks_with_query(&app, &token, &format!("page={invalid}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "page={invalid:?}");
        assert_eq!(body["message"], "Page must be a positive integer");
    }

    for invalid in ["0", "-5", "abc", "1.5", ""] {
        let (status, body) =
            list_tasks_with_query(&app, &token, &format!("per_page={invalid}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "per_page={invalid:?}");
        assert_eq!(body["message"], "per_page must be a positive integer");
    }

    let (status, body) = list_tasks_with_query(&app, &token, "per_page=101").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "per_page must not exceed 100");

    for huge in ["922337203685477582", "18446744073709551615"] {
        let (status, body) =
            list_tasks_with_query(&app, &token, &format!("page={huge}&per_page=10")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "page={huge}");
        assert_eq!(body["message"], "Page is too large");
    }

    let (status, body) =
        list_tasks_with_query(&app, &token, "page=999999999999999999999999&per_page=10").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Page must be a positive integer");

    let (status, body) = list_tasks_with_query(&app, &token, "unknown=value").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid query parameters");

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_filters_by_status_and_rejects_invalid_status() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Status Owner", "task-status-owner").await;

    let pending_one = create_task_with_due_date(&app, &token, "Pending One", "pending", None).await;
    let in_progress =
        create_task_with_due_date(&app, &token, "In Progress Task", "in_progress", None).await;
    let completed =
        create_task_with_due_date(&app, &token, "Completed Task", "completed", None).await;
    let pending_two = create_task_with_due_date(&app, &token, "Pending Two", "pending", None).await;

    let (status, body) =
        list_tasks_with_query(&app, &token, "status=pending&sort_by=title&sort_order=asc").await;
    assert_eq!(status, StatusCode::OK);
    let ids = item_ids(&body);
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&pending_one));
    assert!(ids.contains(&pending_two));
    assert_eq!(body["data"]["pagination"]["total_items"], 2);

    let (status, body) = list_tasks_with_query(&app, &token, "status=in_progress").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![in_progress]);
    assert_eq!(body["data"]["pagination"]["total_items"], 1);

    let (status, body) = list_tasks_with_query(&app, &token, "status=completed").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![completed]);
    assert_eq!(body["data"]["pagination"]["total_items"], 1);

    for invalid in ["archived", "", "PENDING", "done"] {
        let (status, body) =
            list_tasks_with_query(&app, &token, &format!("status={invalid}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "status={invalid:?}");
        assert_eq!(body["message"], "Invalid status filter");
    }

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_search_is_trimmed_case_insensitive_and_literal() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Search Owner", "task-search-owner").await;

    let report_upper =
        create_task_with_due_date(&app, &token, "Write Report", "pending", None).await;
    let report_lower =
        create_task_with_due_date(&app, &token, "read REPORT notes", "pending", None).await;
    let other = create_task_with_due_date(&app, &token, "Other task", "pending", None).await;
    let percent = create_task_with_due_date(&app, &token, "100% done", "pending", None).await;
    let underscore = create_task_with_due_date(&app, &token, "wild_card", "pending", None).await;

    let (status, body) =
        list_tasks_with_query(&app, &token, "search=report&sort_by=title&sort_order=asc").await;
    assert_eq!(status, StatusCode::OK);
    let ids = item_ids(&body);
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&report_upper));
    assert!(ids.contains(&report_lower));
    assert_eq!(body["data"]["pagination"]["total_items"], 2);

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "search=%20%20REPORT%20%20&sort_by=title&sort_order=asc",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body).len(), 2);

    let (status, body) = list_tasks_with_query(&app, &token, "search=").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["pagination"]["total_items"], 5);

    let (status, body) = list_tasks_with_query(&app, &token, "search=%20%20%20").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["pagination"]["total_items"], 5);

    let (status, body) = list_tasks_with_query(&app, &token, "search=%25").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![percent]);

    let (status, body) = list_tasks_with_query(&app, &token, "search=wild_").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![underscore]);

    let (status, body) = list_tasks_with_query(&app, &token, "search=%27%20OR%201%3D1%20--").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));
    assert_eq!(body["data"]["pagination"]["total_items"], 0);

    let (status, body) = list_tasks_with_query(&app, &token, "search=nomatch").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));
    assert_eq!(body["data"]["pagination"]["total_pages"], 0);

    for task_id in [report_upper, report_lower, other, percent, underscore] {
        assert!(task_id > 0);
    }

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_filters_by_due_date_range_and_excludes_null_due_dates() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) = register_and_login(&app, "Date Owner", "task-date-owner").await;

    let jan10 = create_task_with_due_date(
        &app,
        &token,
        "Jan 10",
        "pending",
        Some("2030-01-10T10:00:00Z"),
    )
    .await;
    let jan15_start = create_task_with_due_date(
        &app,
        &token,
        "Jan 15 Start",
        "pending",
        Some("2030-01-15T00:00:00Z"),
    )
    .await;
    let jan15_end = create_task_with_due_date(
        &app,
        &token,
        "Jan 15 End",
        "pending",
        Some("2030-01-15T23:59:59Z"),
    )
    .await;
    let jan20 = create_task_with_due_date(
        &app,
        &token,
        "Jan 20",
        "pending",
        Some("2030-01-20T00:00:00Z"),
    )
    .await;
    let no_due_date = create_task_with_due_date(&app, &token, "No Due Date", "pending", None).await;

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "due_date_from=2030-01-15&sort_by=due_date&sort_order=asc",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ids = item_ids(&body);
    assert_eq!(ids, vec![jan15_start, jan15_end, jan20]);
    assert!(!ids.contains(&no_due_date));
    assert_eq!(body["data"]["pagination"]["total_items"], 3);

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "due_date_to=2030-01-15&sort_by=due_date&sort_order=asc",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ids = item_ids(&body);
    assert_eq!(ids, vec![jan10, jan15_start, jan15_end]);
    assert!(!ids.contains(&no_due_date));

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "due_date_from=2030-01-15&due_date_to=2030-01-15&sort_by=due_date&sort_order=asc",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![jan15_start, jan15_end]);

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "due_date_from=2030-01-10&due_date_to=2030-01-20&sort_by=due_date&sort_order=desc",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![jan20, jan15_end, jan15_start, jan10]);
    assert_eq!(body["data"]["pagination"]["total_items"], 4);

    let (status, body) = list_tasks_with_query(&app, &token, "due_date_from=2030-02-01").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));
    assert_eq!(body["data"]["pagination"]["total_items"], 0);

    for invalid in ["2030-1-5", "2030-02-30", "2030-13-01", "not-a-date", ""] {
        let (status, body) =
            list_tasks_with_query(&app, &token, &format!("due_date_from={invalid}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "due_date_from={invalid:?}");
        assert_eq!(
            body["message"],
            "Invalid due_date_from format; expected YYYY-MM-DD"
        );

        let (status, body) =
            list_tasks_with_query(&app, &token, &format!("due_date_to={invalid}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "due_date_to={invalid:?}");
        assert_eq!(
            body["message"],
            "Invalid due_date_to format; expected YYYY-MM-DD"
        );
    }

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "due_date_from=2030-01-20&due_date_to=2030-01-15",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["message"],
        "due_date_from must not be after due_date_to"
    );

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_sorts_by_each_allowed_field_with_stable_ties() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) = register_and_login(&app, "Sort Owner", "task-sort-owner").await;

    let t1 = create_task_with_due_date(
        &app,
        &token,
        "Charlie",
        "pending",
        Some("2030-01-15T10:00:00Z"),
    )
    .await;
    let t2 = create_task_with_due_date(
        &app,
        &token,
        "Alpha",
        "completed",
        Some("2030-01-10T10:00:00Z"),
    )
    .await;
    let t3 = create_task_with_due_date(
        &app,
        &token,
        "Bravo",
        "in_progress",
        Some("2030-01-15T10:00:00Z"),
    )
    .await;
    let t4 = create_task_with_due_date(&app, &token, "Delta", "pending", None).await;

    // t3 and t4 deliberately share created_at to exercise the id tie-break.
    set_task_timestamps(&pool, t1, "2030-01-01T00:00:00Z", "2030-01-01T05:00:00Z").await;
    set_task_timestamps(&pool, t2, "2030-01-02T00:00:00Z", "2030-01-01T01:00:00Z").await;
    set_task_timestamps(&pool, t3, "2030-01-03T00:00:00Z", "2030-01-01T03:00:00Z").await;
    set_task_timestamps(&pool, t4, "2030-01-03T00:00:00Z", "2030-01-01T02:00:00Z").await;

    // Default: created_at DESC, id DESC as deterministic tie-break.
    let (status, body) = list_tasks_with_query(&app, &token, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![t4, t3, t2, t1]);

    let (status, body) =
        list_tasks_with_query(&app, &token, "sort_by=created_at&sort_order=asc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![t1, t2, t3, t4]);

    let (status, body) =
        list_tasks_with_query(&app, &token, "sort_by=created_at&sort_order=desc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![t4, t3, t2, t1]);

    let (status, body) =
        list_tasks_with_query(&app, &token, "sort_by=updated_at&sort_order=asc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![t2, t4, t3, t1]);

    let (status, body) =
        list_tasks_with_query(&app, &token, "sort_by=updated_at&sort_order=desc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![t1, t3, t4, t2]);

    let (status, body) = list_tasks_with_query(&app, &token, "sort_by=title&sort_order=asc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        item_titles(&body),
        vec!["Alpha", "Bravo", "Charlie", "Delta"]
    );

    let (status, body) = list_tasks_with_query(&app, &token, "sort_by=title&sort_order=desc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        item_titles(&body),
        vec!["Delta", "Charlie", "Bravo", "Alpha"]
    );

    // Equal due dates (t1/t3) are tie-broken by id; NULL due dates stay last.
    let (status, body) =
        list_tasks_with_query(&app, &token, "sort_by=due_date&sort_order=asc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![t2, t1, t3, t4]);

    let (status, body) =
        list_tasks_with_query(&app, &token, "sort_by=due_date&sort_order=desc").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![t3, t1, t2, t4]);

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_rejects_invalid_sort_options() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Invalid Sort Owner", "task-sort-invalid").await;

    for invalid in ["", "name", "id", "TITLE", "title%3B%20DROP%20TABLE%20tasks"] {
        let (status, body) =
            list_tasks_with_query(&app, &token, &format!("sort_by={invalid}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "sort_by={invalid:?}");
        assert_eq!(body["message"], "Invalid sort_by value");
    }

    for invalid in ["", "ascending", "ASC", "desc%3B%20DROP%20TABLE%20tasks"] {
        let (status, body) =
            list_tasks_with_query(&app, &token, &format!("sort_order={invalid}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "sort_order={invalid:?}");
        assert_eq!(body["message"], "Invalid sort_order value");
    }

    let (status, body) = list_tasks_with_query(&app, &token, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_combines_search_status_sort_and_pagination() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, token) =
        register_and_login(&app, "Combined Owner", "task-combined-owner").await;

    let alpha = create_task_with_due_date(
        &app,
        &token,
        "Alpha Report",
        "pending",
        Some("2030-02-10T10:00:00Z"),
    )
    .await;
    let beta = create_task_with_due_date(
        &app,
        &token,
        "Beta report",
        "pending",
        Some("2030-02-05T10:00:00Z"),
    )
    .await;
    let epsilon = create_task_with_due_date(
        &app,
        &token,
        "Epsilon report",
        "pending",
        Some("2030-02-20T10:00:00Z"),
    )
    .await;
    let _gamma = create_task_with_due_date(
        &app,
        &token,
        "Gamma REPORT",
        "completed",
        Some("2030-02-15T10:00:00Z"),
    )
    .await;
    let _delta = create_task_with_due_date(
        &app,
        &token,
        "Delta report",
        "in_progress",
        Some("2030-02-12T10:00:00Z"),
    )
    .await;
    let _zeta = create_task_with_due_date(
        &app,
        &token,
        "Zeta other",
        "pending",
        Some("2030-02-25T10:00:00Z"),
    )
    .await;
    let old_report = create_task_with_due_date(
        &app,
        &token,
        "Old report",
        "pending",
        Some("2030-01-15T10:00:00Z"),
    )
    .await;

    // Search + status + sorting + pagination.
    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "search=report&status=pending&sort_by=title&sort_order=asc&page=1&per_page=2",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_titles(&body), vec!["Alpha Report", "Beta report"]);
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 1,
            "per_page": 2,
            "total_items": 4,
            "total_pages": 2
        })
    );

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "search=report&status=pending&sort_by=title&sort_order=asc&page=2&per_page=2",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![epsilon, old_report]);
    assert_eq!(body["data"]["pagination"]["total_items"], 4);
    assert_eq!(body["data"]["pagination"]["total_pages"], 2);

    // Date range + status + sorting + pagination.
    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "search=report&status=pending&due_date_from=2030-02-01&due_date_to=2030-02-28&sort_by=due_date&sort_order=asc&page=1&per_page=2",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![beta, alpha]);
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 1,
            "per_page": 2,
            "total_items": 3,
            "total_pages": 2
        })
    );

    let (status, body) = list_tasks_with_query(
        &app,
        &token,
        "search=report&status=pending&due_date_from=2030-02-01&due_date_to=2030-02-28&sort_by=due_date&sort_order=asc&page=2&per_page=2",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![epsilon]);
    assert_eq!(body["data"]["pagination"]["total_items"], 3);
    assert_eq!(body["data"]["pagination"]["total_pages"], 2);

    cleanup_user(&pool, owner_id).await;
    pool.close().await;
}

#[tokio::test]
async fn task_list_ownership_isolation_applies_to_all_query_combinations() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let (owner_id, _email, owner_token) =
        register_and_login(&app, "Isolation Owner", "task-iso-owner").await;
    let (other_id, _other_email, other_token) =
        register_and_login(&app, "Isolation Other", "task-iso-other").await;
    let (admin_id, admin_token) = create_admin(&app, &pool, "task-iso-admin").await;

    let owner_task = create_task_with_due_date(
        &app,
        &owner_token,
        "Secret Report Owner",
        "pending",
        Some("2030-03-10T10:00:00Z"),
    )
    .await;
    let other_task = create_task_with_due_date(
        &app,
        &other_token,
        "Secret Report Other",
        "pending",
        Some("2030-03-11T10:00:00Z"),
    )
    .await;
    let _owner_completed = create_task_with_due_date(
        &app,
        &owner_token,
        "Secret Report Completed",
        "completed",
        Some("2030-03-12T10:00:00Z"),
    )
    .await;
    let _owner_outside = create_task_with_due_date(
        &app,
        &owner_token,
        "Secret Report Old",
        "pending",
        Some("2030-01-01T10:00:00Z"),
    )
    .await;

    let combined = "search=secret&status=pending&due_date_from=2030-03-01&due_date_to=2030-03-31&sort_by=title&sort_order=asc&page=1&per_page=10";

    let (status, body) = list_tasks_with_query(&app, &owner_token, combined).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![owner_task]);
    assert_eq!(body["data"]["pagination"]["total_items"], 1);
    assert!(
        body["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|task| task["user_id"] == owner_id)
    );

    let (status, body) = list_tasks_with_query(&app, &other_token, combined).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_ids(&body), vec![other_task]);
    assert_eq!(body["data"]["pagination"]["total_items"], 1);
    assert!(
        body["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|task| task["user_id"] == other_id)
    );

    let (status, body) = list_tasks_with_query(&app, &admin_token, combined).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["items"], json!([]));
    assert_eq!(
        body["data"]["pagination"],
        json!({
            "current_page": 1,
            "per_page": 10,
            "total_items": 0,
            "total_pages": 0
        })
    );

    let (status, body) = list_tasks_with_query(&app, &owner_token, "search=Report").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["pagination"]["total_items"], 3);
    assert!(
        body["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|task| task["user_id"] == owner_id)
    );

    cleanup_user(&pool, admin_id).await;
    cleanup_user(&pool, owner_id).await;
    cleanup_user(&pool, other_id).await;
    pool.close().await;
}

// --- Phase 8.2: Authentication resource protection ------------------------

#[tokio::test]
async fn login_rate_limit_returns_429_envelope_and_retry_after() {
    let pool = test_pool().await;
    let app = test_app_with_config(
        &pool,
        auth_rate_limits(rate_limit_rule(2, 60), rate_limit_rule(50, 60)),
    );
    let email = unique_email("login-rate-limit");
    let (status, registered) = register_user(&app, "Rate Limit User", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&registered);

    for _ in 0..2 {
        let (status, body) = login_user(&app, &email, "WrongPassword123!").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["message"], "Invalid email or password");
    }

    let response = send_json_request_with_extra_headers(
        app.clone(),
        "POST",
        "/api/v1/auth/login",
        json!({ "email": email, "password": TEST_PASSWORD }),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .expect("429 response should include Retry-After")
        .to_str()
        .expect("Retry-After should be visible ASCII")
        .parse::<u64>()
        .expect("Retry-After should be an integer number of seconds");
    assert!((1..=60).contains(&retry_after));

    let (status, body) = read_json_response(response).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body,
        json!({
            "success": false,
            "message": "Too many requests. Please try again later."
        })
    );
    assert!(body.get("data").is_none());

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn register_rate_limit_returns_429_without_blocking_login_bucket() {
    let pool = test_pool().await;
    let app = test_app_with_config(
        &pool,
        auth_rate_limits(rate_limit_rule(1, 60), rate_limit_rule(2, 600)),
    );
    let email = unique_email("register-rate-limit");
    let (status, registered) = register_user(&app, "Register Limit", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&registered);

    let (status, body) = register_user(&app, "Register Duplicate", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["message"], "Email already exists");

    let response = send_json_request_with_extra_headers(
        app.clone(),
        "POST",
        "/api/v1/auth/register",
        json!({
            "name": "Blocked Registration",
            "email": unique_email("blocked-registration"),
            "password": TEST_PASSWORD
        }),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .expect("429 response should include Retry-After")
        .to_str()
        .expect("Retry-After should be visible ASCII")
        .parse::<u64>()
        .expect("Retry-After should be an integer number of seconds");
    assert!((1..=600).contains(&retry_after));

    let (status, body) = read_json_response(response).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body,
        json!({
            "success": false,
            "message": "Too many requests. Please try again later."
        })
    );

    // The exhausted registration bucket must not consume login capacity.
    let (status, login) = login_user(&app, &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        login["data"]["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn login_and_register_rate_limit_buckets_are_independent() {
    let app = routes::create_router(test_state_without_database(auth_rate_limits(
        rate_limit_rule(1, 60),
        rate_limit_rule(1, 60),
    )));

    let (status, body) =
        send_json_request(app.clone(), "POST", "/api/v1/auth/login", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let (status, body) =
        send_json_request(app.clone(), "POST", "/api/v1/auth/login", json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body["message"],
        "Too many requests. Please try again later."
    );

    // Registration has its own fresh bucket even though login is limited.
    let (status, body) =
        send_json_request(app.clone(), "POST", "/api/v1/auth/register", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    let (status, body) = send_json_request(app, "POST", "/api/v1/auth/register", json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body["message"],
        "Too many requests. Please try again later."
    );
}

#[tokio::test]
async fn peer_ip_buckets_are_independent_and_spoofed_headers_are_ignored() {
    let state = test_state_without_database(auth_rate_limits(
        rate_limit_rule(1, 60),
        rate_limit_rule(1, 60),
    ));
    let app_a = test_app_with_peer_ip(state.clone(), [203, 0, 113, 10]);
    let app_b = test_app_with_peer_ip(state, [203, 0, 113, 11]);

    let response = send_json_request_with_extra_headers(
        app_a.clone(),
        "POST",
        "/api/v1/auth/login",
        json!({}),
        &[],
    )
    .await;
    let (status, body) = read_json_response(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");

    // A different X-Forwarded-For / X-Real-IP / Forwarded value cannot create
    // a fresh bucket for the same peer IP.
    let response = send_json_request_with_extra_headers(
        app_a,
        "POST",
        "/api/v1/auth/login",
        json!({}),
        &[
            ("x-forwarded-for", "198.51.100.7"),
            ("x-real-ip", "198.51.100.8"),
            ("forwarded", "for=198.51.100.9"),
        ],
    )
    .await;
    let (status, body) = read_json_response(response).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body["message"],
        "Too many requests. Please try again later."
    );

    // A genuinely different peer address has its own counter.
    let response = send_json_request_with_extra_headers(
        app_b,
        "POST",
        "/api/v1/auth/login",
        json!({}),
        &[("x-forwarded-for", "203.0.113.10")],
    )
    .await;
    let (status, body) = read_json_response(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");
}

#[tokio::test(start_paused = true)]
async fn rate_limit_window_expires_and_requests_are_allowed_again() {
    let app = routes::create_router(test_state_without_database(auth_rate_limits(
        rate_limit_rule(1, 60),
        rate_limit_rule(1, 60),
    )));

    let (status, _) = send_json_request(app.clone(), "POST", "/api/v1/auth/login", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) =
        send_json_request(app.clone(), "POST", "/api/v1/auth/login", json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body["message"],
        "Too many requests. Please try again later."
    );

    tokio::time::advance(Duration::from_secs(60)).await;

    let (status, body) = send_json_request(app, "POST", "/api/v1/auth/login", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid request body");
}

#[tokio::test]
async fn rate_limit_only_applies_to_configured_auth_routes() {
    let app = routes::create_router(test_state_without_database(auth_rate_limits(
        rate_limit_rule(1, 60),
        rate_limit_rule(1, 60),
    )));

    let (status, _) = send_json_request(app.clone(), "POST", "/api/v1/auth/login", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send_json_request(app.clone(), "POST", "/api/v1/auth/login", json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let (status, body) = send_request(app.clone(), "GET", "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["application"], "task-management-api");

    let (status, body) = send_request(app.clone(), "GET", "/api/v1/auth/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Authentication required");

    let (status, _) = send_request(app, "GET", "/not-a-route").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn overlong_login_password_is_rejected_before_database_or_argon2() {
    let app = router_without_database();
    let max_plus_one_ascii = format!("Aa1!{}", "x".repeat(MAX_PASSWORD_LENGTH - 3));
    let max_plus_one_multibyte = "é".repeat(MAX_PASSWORD_LENGTH + 1);

    for password in [max_plus_one_ascii, max_plus_one_multibyte] {
        let (status, body) = login_user(&app, "unknown@example.test", &password).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["success"], false);
        assert_eq!(body["message"], "Password must not exceed 128 characters");
        assert!(body.get("data").is_none());
    }
}

#[tokio::test]
async fn login_password_maximum_is_consistent_with_registration_policy() {
    let pool = test_pool().await;
    let app = test_app(&pool);
    let email = unique_email("max-password");
    let max_password = format!("Aa1!{}", "x".repeat(MAX_PASSWORD_LENGTH - 4));
    assert_eq!(max_password.chars().count(), MAX_PASSWORD_LENGTH);

    let (status, registered) = register_user(&app, "Max Password", &email, &max_password).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&registered);

    let (status, login) = login_user(&app, &email, &max_password).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        login["data"]["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    let overlong = format!("Aa1!{}", "x".repeat(MAX_PASSWORD_LENGTH - 3));
    assert_eq!(overlong.chars().count(), MAX_PASSWORD_LENGTH + 1);
    let unknown_email = unique_email("max-password-unknown");

    let (existing_status, existing_body) = login_user(&app, &email, &overlong).await;
    assert_eq!(existing_status, StatusCode::BAD_REQUEST);
    assert_eq!(existing_body["success"], false);
    assert_eq!(
        existing_body["message"],
        "Password must not exceed 128 characters"
    );

    let (unknown_status, unknown_body) = login_user(&app, &unknown_email, &overlong).await;
    assert_eq!(unknown_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        unknown_body, existing_body,
        "oversized password rejection must not reveal account existence"
    );

    let multibyte_overlong = "é".repeat(MAX_PASSWORD_LENGTH + 1);
    let (multibyte_status, multibyte_body) =
        login_user(&app, &unknown_email, &multibyte_overlong).await;
    assert_eq!(multibyte_status, StatusCode::BAD_REQUEST);
    assert_eq!(multibyte_body, existing_body);

    let registration_email = unique_email("max-password-register");
    let (status, body) = register_user(&app, "Overlong", &registration_email, &overlong).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Password must not exceed 128 characters");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&registration_email)
        .fetch_one(&pool)
        .await
        .expect("count query should succeed");
    assert_eq!(count, 0);

    cleanup_user(&pool, id).await;
    pool.close().await;
}

#[tokio::test]
async fn auth_endpoints_work_with_explicit_argon2_concurrency_limit() {
    let pool = test_pool().await;
    let state = test_state_with_config(pool.clone(), AuthRateLimitConfig::default(), 1);
    let app = routes::create_router(state);
    let email = unique_email("argon2-config");
    let (status, registered) = register_user(&app, "Argon2 Config", &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user_id(&registered);

    let (status, body) = login_user(&app, &email, TEST_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert!(
        body["data"]["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    cleanup_user(&pool, id).await;
    pool.close().await;
}
