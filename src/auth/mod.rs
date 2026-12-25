//! Authentication primitives: Argon2 password hashing, JWT handling,
//! and the authenticated-user identity.

use chrono::{DateTime, Utc};

use crate::models::{Role, User};

pub mod jwt;
pub mod password;

pub use jwt::{Claims, JwtError, JwtService, TokenClaims};
pub use password::{
    Argon2Limiter, PasswordError, PasswordTaskError, hash_password, verify_password,
};

/// Identity of an authenticated, currently-active account.
///
/// This is produced by the Axum extractor after verifying the JWT and
/// loading the current database row. It contains no password hash.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub role: Role,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl AuthenticatedUser {
    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }
}

impl From<User> for AuthenticatedUser {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role,
            created_at: user.created_at,
            updated_at: user.updated_at,
        }
    }
}
