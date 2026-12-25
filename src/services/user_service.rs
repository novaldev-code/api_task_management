//! User business logic and account-level authorization.

use crate::{
    auth::AuthenticatedUser,
    dto::{CreateUserRequest, UpdateUserRequest, UserResponse},
    errors::AppError,
    models::Role,
    repositories::{UserRepository, UserRepositoryError},
    validation::{ValidationError, validate_email, validate_name},
};

/// Placeholder stored in `password_hash` for administrative accounts
/// created through `POST /api/v1/users`.
///
/// The leading `!` makes this value invalid as an Argon2 PHC hash, so the
/// password verifier treats it as a locked/unusable credential. These
/// accounts cannot log in until a future secure password-setup flow exists.
pub const PLACEHOLDER_PASSWORD_HASH: &str = "!disabled-account:no-password-set";

/// Business rules for users. Handles validation, normalization,
/// authorization, and translating repository failures into application
/// errors.
#[derive(Debug, Clone)]
pub struct UserService {
    repository: UserRepository,
}

impl UserService {
    pub fn new(repository: UserRepository) -> Self {
        Self { repository }
    }

    /// Admin-only: create an account with the locked placeholder password.
    pub async fn create_user(
        &self,
        actor: &AuthenticatedUser,
        input: CreateUserRequest,
    ) -> Result<UserResponse, AppError> {
        require_admin(actor)?;

        let name = validate_name(&input.name).map_err(validation_error)?;
        let email = validate_email(&input.email).map_err(validation_error)?;

        let user = self
            .repository
            .create_user(&name, &email, PLACEHOLDER_PASSWORD_HASH, Role::User)
            .await
            .map_err(repository_error)?;

        Ok(UserResponse::from(user))
    }

    /// Admin-only: list every account.
    pub async fn list_users(
        &self,
        actor: &AuthenticatedUser,
    ) -> Result<Vec<UserResponse>, AppError> {
        require_admin(actor)?;

        let users = self
            .repository
            .find_all_users()
            .await
            .map_err(repository_error)?;

        Ok(users.into_iter().map(UserResponse::from).collect())
    }

    /// Own account for a regular user; any account for an admin.
    pub async fn get_user(
        &self,
        actor: &AuthenticatedUser,
        id: i64,
    ) -> Result<UserResponse, AppError> {
        require_self_or_admin(actor, id)?;

        // The extractor already loaded the actor's current row, so reading
        // one's own account does not need a second query.
        if actor.id == id {
            return Ok(UserResponse::from(actor));
        }

        let user = self
            .repository
            .find_user_by_id(id)
            .await
            .map_err(repository_error)?
            .ok_or_else(user_not_found)?;

        Ok(UserResponse::from(user))
    }

    /// Own account for a regular user; any account for an admin.
    /// The update never changes `role` or `password_hash`.
    pub async fn update_user(
        &self,
        actor: &AuthenticatedUser,
        id: i64,
        input: UpdateUserRequest,
    ) -> Result<UserResponse, AppError> {
        require_self_or_admin(actor, id)?;

        let name = validate_name(&input.name).map_err(validation_error)?;
        let email = validate_email(&input.email).map_err(validation_error)?;

        let user = self
            .repository
            .update_user(id, &name, &email)
            .await
            .map_err(repository_error)?
            .ok_or_else(user_not_found)?;

        Ok(UserResponse::from(user))
    }

    /// Own account for a regular user; any account for an admin.
    pub async fn delete_user(&self, actor: &AuthenticatedUser, id: i64) -> Result<(), AppError> {
        require_self_or_admin(actor, id)?;

        let deleted = self
            .repository
            .delete_user(id)
            .await
            .map_err(repository_error)?;

        if deleted {
            Ok(())
        } else {
            Err(user_not_found())
        }
    }
}

fn require_admin(actor: &AuthenticatedUser) -> Result<(), AppError> {
    if actor.is_admin() {
        Ok(())
    } else {
        Err(AppError::Forbidden("Admin privileges required".to_string()))
    }
}

fn require_self_or_admin(actor: &AuthenticatedUser, target_id: i64) -> Result<(), AppError> {
    if actor.is_admin() || actor.id == target_id {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "You do not have permission to access this account".to_string(),
        ))
    }
}

fn validation_error(err: ValidationError) -> AppError {
    AppError::BadRequest(err.to_string())
}

fn user_not_found() -> AppError {
    AppError::NotFound("User not found".to_string())
}

/// Map repository failures to safe HTTP-layer errors.
///
/// The original database error is preserved inside `AppError::Internal`
/// for server-side logging, but the client only sees a generic 500.
pub(crate) fn repository_error(err: UserRepositoryError) -> AppError {
    match err {
        UserRepositoryError::DuplicateEmail => {
            AppError::Conflict("Email already exists".to_string())
        }
        UserRepositoryError::Database(source) => AppError::Internal(anyhow::Error::new(source)),
    }
}
