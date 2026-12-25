//! Authentication business logic: registration, login, and active-account
//! validation for authenticated requests.

use crate::{
    auth::password::dummy_verify,
    auth::{
        Argon2Limiter, AuthenticatedUser, JwtService, PasswordError, PasswordTaskError,
        hash_password, verify_password,
    },
    dto::{AuthUserResponse, LoginRequest, LoginResponse, RegisterRequest},
    errors::AppError,
    models::Role,
    repositories::UserRepository,
    validation::{validate_email, validate_login_password, validate_name, validate_password},
};

use super::user_service::repository_error;

/// Business rules for authentication. Hashing and verification run on
/// Tokio's blocking pool behind a shared concurrency limiter so Argon2's
/// memory-hard CPU work cannot stall the async executor or grow without
/// bound.
#[derive(Debug, Clone)]
pub struct AuthService {
    repository: UserRepository,
    jwt: JwtService,
    argon2: Argon2Limiter,
}

impl AuthService {
    /// Build a service with the default Argon2 concurrency limit.
    pub fn new(repository: UserRepository, jwt: JwtService) -> Self {
        Self::with_argon2_limit(
            repository,
            jwt,
            crate::config::DEFAULT_ARGON2_MAX_CONCURRENCY,
        )
    }

    /// Build a service with an explicit shared Argon2 concurrency limit.
    pub fn with_argon2_limit(
        repository: UserRepository,
        jwt: JwtService,
        max_concurrent: usize,
    ) -> Self {
        Self {
            repository,
            jwt,
            argon2: Argon2Limiter::new(max_concurrent),
        }
    }

    /// Register a public account. Role is always `user`; the request DTO
    /// has no role field, and the hash is always Argon2id with a fresh salt.
    pub async fn register(&self, input: RegisterRequest) -> Result<AuthUserResponse, AppError> {
        let name =
            validate_name(&input.name).map_err(|err| AppError::BadRequest(err.to_string()))?;
        let email =
            validate_email(&input.email).map_err(|err| AppError::BadRequest(err.to_string()))?;
        validate_password(&input.password).map_err(|err| AppError::BadRequest(err.to_string()))?;

        let password = input.password;
        let password_hash = self
            .argon2
            .run_blocking(move || hash_password(&password))
            .await
            .map_err(password_task_error)?
            .map_err(password_hash_error)?;

        let user = self
            .repository
            .create_user(&name, &email, &password_hash, Role::User)
            .await
            .map_err(repository_error)?;

        Ok(AuthUserResponse::from(user))
    }

    /// Verify credentials and issue an HS256 JWT.
    ///
    /// Unknown email, wrong password, and unusable/placeholder stored
    /// hashes all produce the same 401 error so account existence is not
    /// leaked. Argon2 work is still performed in the missing/unusable
    /// branches to reduce timing differences.
    pub async fn login(&self, input: LoginRequest) -> Result<LoginResponse, AppError> {
        let LoginRequest { email, password } = input;

        let email = validate_email(&email).map_err(|err| AppError::BadRequest(err.to_string()))?;
        // Validate length before any database lookup or Argon2 work. This
        // keeps unknown and existing emails indistinguishable for invalid
        // input and prevents oversized passwords from consuming hashing
        // capacity.
        validate_login_password(&password).map_err(|err| AppError::BadRequest(err.to_string()))?;

        let user = self
            .repository
            .find_user_by_email(&email)
            .await
            .map_err(repository_error)?;

        let Some(user) = user else {
            self.argon2
                .run_blocking(move || dummy_verify(&password))
                .await
                .map_err(password_task_error)?;
            return Err(invalid_credentials());
        };

        let stored_hash = user.password_hash.clone();
        let verification = self
            .argon2
            .run_blocking(move || {
                match verify_password(&password, &stored_hash) {
                    // Placeholder/locked accounts still pay the Argon2 cost.
                    Err(PasswordError::UnusableHash) => {
                        dummy_verify(&password);
                        Err(PasswordError::UnusableHash)
                    }
                    result => result,
                }
            })
            .await
            .map_err(password_task_error)?;

        match verification {
            Ok(()) => {}
            Err(PasswordError::Mismatch | PasswordError::UnusableHash) => {
                return Err(invalid_credentials());
            }
            Err(PasswordError::Hash) => {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "unexpected password hashing failure during login"
                )));
            }
        }

        let token = self
            .jwt
            .issue_token(user.id)
            .map_err(|err| AppError::Internal(anyhow::Error::new(err)))?;

        Ok(LoginResponse {
            token,
            token_type: "Bearer",
            expires_in: self.jwt.expiration_secs(),
            user: AuthUserResponse::from(user),
        })
    }

    /// Verify a Bearer token and load the current account row.
    ///
    /// This single lookup rejects tokens for deleted accounts and picks up
    /// the current role and profile without extra queries in handlers.
    pub async fn authenticate_token(&self, token: &str) -> Result<AuthenticatedUser, AppError> {
        let claims = self.jwt.decode_token(token).map_err(|_| invalid_token())?;

        let user = self
            .repository
            .find_user_by_id(claims.user_id)
            .await
            .map_err(repository_error)?
            .ok_or_else(invalid_token)?;

        Ok(AuthenticatedUser::from(user))
    }

    /// Safe response for `GET /api/v1/auth/me`.
    pub fn current_user(&self, user: &AuthenticatedUser) -> AuthUserResponse {
        AuthUserResponse::from(user)
    }
}

fn password_task_error(err: PasswordTaskError) -> AppError {
    AppError::Internal(anyhow::anyhow!(
        "blocking authentication task failed: {err}"
    ))
}

fn password_hash_error(err: PasswordError) -> AppError {
    AppError::Internal(anyhow::Error::new(err))
}

fn invalid_credentials() -> AppError {
    AppError::Unauthorized("Invalid email or password".to_string())
}

fn invalid_token() -> AppError {
    AppError::Unauthorized("Invalid or expired token".to_string())
}
