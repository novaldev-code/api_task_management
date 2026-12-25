//! JWT issuing and validation using HS256.
//!
//! Tokens always use HS256, carry a typed [`Claims`] payload with issuer,
//! audience, subject, issued-at, and expiration, and are validated with
//! explicit algorithm, issuer, audience, and expiration checks.

use std::fmt;

use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{JwtConfig, MAX_JWT_EXPIRATION_SECS, validate_jwt_secret};

pub const JWT_ISSUER: &str = "task-management-api";
pub const JWT_AUDIENCE: &str = "task-management-api-clients";

/// Type-safe JWT claims. `sub` is the user ID serialized as a string,
/// as required by RFC 7519.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    pub exp: usize,
    pub iat: usize,
    pub iss: String,
    pub aud: String,
}

/// Validated identity extracted from a token's claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenClaims {
    pub user_id: i64,
    pub issued_at: usize,
    pub expires_at: usize,
}

/// JWT layer errors. Messages never include the signing secret or token.
#[derive(Debug, Error)]
pub enum JwtError {
    #[error("JWT secret is invalid")]
    InvalidSecret,

    #[error("JWT expiration must be between 1 and 3600 seconds")]
    InvalidExpiration,

    #[error("failed to generate token")]
    Generation(#[source] jsonwebtoken::errors::Error),

    #[error("token is invalid or expired")]
    InvalidToken,

    #[error("system clock is out of range")]
    InvalidClock,
}

/// Signs and verifies HS256 JWTs. Cloning is cheap enough for shared state.
#[derive(Clone)]
pub struct JwtService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    expiration_secs: u64,
}

impl fmt::Debug for JwtService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtService")
            .field("encoding_key", &"<redacted>")
            .field("decoding_key", &"<redacted>")
            .field("expiration_secs", &self.expiration_secs)
            .finish()
    }
}

impl JwtService {
    /// Create a service from a secret and token lifetime in seconds.
    ///
    /// The secret is validated with the same rules as application startup.
    pub fn new(secret: &str, expiration_secs: u64) -> Result<Self, JwtError> {
        validate_jwt_secret(secret).map_err(|_| JwtError::InvalidSecret)?;
        if !(1..=MAX_JWT_EXPIRATION_SECS).contains(&expiration_secs) {
            return Err(JwtError::InvalidExpiration);
        }

        let encoding_key =
            EncodingKey::from_secret(secret.as_bytes()).map_err(|_| JwtError::InvalidSecret)?;
        let decoding_key =
            DecodingKey::from_secret(secret.as_bytes()).map_err(|_| JwtError::InvalidSecret)?;

        Ok(Self {
            encoding_key,
            decoding_key,
            expiration_secs,
        })
    }

    /// Build from validated [`JwtConfig`].
    pub fn from_config(config: &JwtConfig) -> Result<Self, JwtError> {
        Self::new(config.secret(), config.expiration_secs())
    }

    /// Configured token lifetime in seconds.
    pub fn expiration_secs(&self) -> u64 {
        self.expiration_secs
    }

    /// Issue a token for `user_id`, expiring after the configured lifetime.
    pub fn issue_token(&self, user_id: i64) -> Result<String, JwtError> {
        let now = current_timestamp()?;
        let ttl = usize::try_from(self.expiration_secs).map_err(|_| JwtError::InvalidExpiration)?;
        let expires_at = now.checked_add(ttl).ok_or(JwtError::InvalidExpiration)?;
        self.issue_token_at(user_id, now, expires_at)
    }

    /// Issue a token with explicit `iat`/`exp` timestamps in Unix seconds.
    ///
    /// This is used by tests to exercise clock boundaries (for example an
    /// already-expired token). A token must still have `exp > iat`.
    pub fn issue_token_at(
        &self,
        user_id: i64,
        issued_at: usize,
        expires_at: usize,
    ) -> Result<String, JwtError> {
        if user_id <= 0 || expires_at <= issued_at {
            return Err(JwtError::InvalidToken);
        }
        let max_lifetime =
            usize::try_from(MAX_JWT_EXPIRATION_SECS).map_err(|_| JwtError::InvalidToken)?;
        if expires_at - issued_at > max_lifetime {
            return Err(JwtError::InvalidToken);
        }

        let claims = Claims {
            sub: user_id.to_string(),
            exp: expires_at,
            iat: issued_at,
            iss: JWT_ISSUER.to_string(),
            aud: JWT_AUDIENCE.to_string(),
        };

        encode(&Header::new(Algorithm::HS256), &claims, &self.encoding_key)
            .map_err(JwtError::Generation)
    }

    /// Verify signature, algorithm, expiration, issuer, and audience,
    /// then return the typed identity from the claims.
    pub fn decode_token(&self, token: &str) -> Result<TokenClaims, JwtError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        validation.validate_exp = true;
        validation.validate_nbf = false;
        validation.validate_aud = true;
        validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
        validation.set_issuer(&[JWT_ISSUER]);
        validation.set_audience(&[JWT_AUDIENCE]);

        let data = decode::<Claims>(token, &self.decoding_key, &validation)
            .map_err(|_| JwtError::InvalidToken)?;

        if data.header.alg != Algorithm::HS256 {
            return Err(JwtError::InvalidToken);
        }

        let user_id = data
            .claims
            .sub
            .parse::<i64>()
            .map_err(|_| JwtError::InvalidToken)?;
        if user_id <= 0 {
            return Err(JwtError::InvalidToken);
        }

        if data.claims.exp <= data.claims.iat {
            return Err(JwtError::InvalidToken);
        }
        let max_lifetime =
            usize::try_from(MAX_JWT_EXPIRATION_SECS).map_err(|_| JwtError::InvalidToken)?;
        if data.claims.exp - data.claims.iat > max_lifetime {
            return Err(JwtError::InvalidToken);
        }

        let now = current_timestamp()?;
        if data.claims.iat > now {
            return Err(JwtError::InvalidToken);
        }

        Ok(TokenClaims {
            user_id,
            issued_at: data.claims.iat,
            expires_at: data.claims.exp,
        })
    }
}

fn current_timestamp() -> Result<usize, JwtError> {
    usize::try_from(Utc::now().timestamp()).map_err(|_| JwtError::InvalidClock)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SECRET: &str = "Q7mN2vX9pL4cR8sT1wY6zB3kF5hJ0gD2";
    const OTHER_SECRET: &str = "Z9xW3vU7tS1rQ5pO8nM2lK6jI0hG4fE2";

    fn service() -> JwtService {
        JwtService::new(SECRET, 3600).expect("test secret should be valid")
    }

    fn valid_claims_json() -> serde_json::Value {
        let now = current_timestamp().expect("clock should be valid");
        json!({
            "sub": "1",
            "exp": now + 3600,
            "iat": now,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
        })
    }

    fn assert_claims_rejected(claims: &serde_json::Value) {
        let key = EncodingKey::from_secret(SECRET.as_bytes()).expect("key valid");
        let token = encode(&Header::new(Algorithm::HS256), claims, &key)
            .expect("test token generation should work");
        let service = service();

        assert!(matches!(
            service.decode_token(&token),
            Err(JwtError::InvalidToken)
        ));
    }

    #[test]
    fn issues_and_decodes_valid_token() {
        let service = service();
        let token = service.issue_token(42).expect("token should be issued");
        let claims = service.decode_token(&token).expect("token should decode");

        assert_eq!(claims.user_id, 42);
        assert!(claims.expires_at > claims.issued_at);
    }

    #[test]
    fn tampered_token_is_rejected() {
        let service = service();
        let token = service.issue_token(42).expect("token should be issued");
        let mut tampered = token.into_bytes();
        let last = tampered.last_mut().expect("token must not be empty");
        *last = if *last == b'a' { b'b' } else { b'a' };
        let tampered = String::from_utf8(tampered).expect("still utf8");

        assert!(matches!(
            service.decode_token(&tampered),
            Err(JwtError::InvalidToken)
        ));
    }

    #[test]
    fn token_signed_with_another_secret_is_rejected() {
        let issuer = JwtService::new(OTHER_SECRET, 3600).expect("secret valid");
        let verifier = service();
        let token = issuer.issue_token(7).expect("token should be issued");

        assert!(matches!(
            verifier.decode_token(&token),
            Err(JwtError::InvalidToken)
        ));
    }

    #[test]
    fn expired_token_is_rejected() {
        let service = service();
        let now = current_timestamp().expect("clock should be valid");
        let token = service
            .issue_token_at(1, now - 7200, now - 3600)
            .expect("expired token can be generated for tests");

        assert!(matches!(
            service.decode_token(&token),
            Err(JwtError::InvalidToken)
        ));
    }

    #[test]
    fn non_hs256_algorithm_is_rejected() {
        let service = service();
        let now = current_timestamp().expect("clock should be valid");
        let claims = Claims {
            sub: "1".to_string(),
            exp: now + 3600,
            iat: now,
            iss: JWT_ISSUER.to_string(),
            aud: JWT_AUDIENCE.to_string(),
        };
        let key = EncodingKey::from_secret(SECRET.as_bytes()).expect("key valid");
        let token = encode(&Header::new(Algorithm::HS512), &claims, &key)
            .expect("HS512 token generation should work");

        assert!(matches!(
            service.decode_token(&token),
            Err(JwtError::InvalidToken)
        ));
    }

    #[test]
    fn token_with_wrong_issuer_is_rejected() {
        let mut claims = valid_claims_json();
        claims["iss"] = json!("another-issuer");

        assert_claims_rejected(&claims);
    }

    #[test]
    fn token_with_wrong_audience_is_rejected() {
        let mut claims = valid_claims_json();
        claims["aud"] = json!("another-audience");

        assert_claims_rejected(&claims);
    }

    #[test]
    fn token_missing_required_claim_is_rejected() {
        for claim in ["exp", "sub", "iss", "aud", "iat"] {
            let mut claims = valid_claims_json();
            let object = claims.as_object_mut().expect("claims should be an object");
            assert!(object.remove(claim).is_some(), "claim {claim} should exist");

            assert_claims_rejected(&claims);
        }
    }

    #[test]
    fn token_with_future_iat_is_rejected() {
        let now = current_timestamp().expect("clock should be valid");
        let claims = json!({
            "sub": "1",
            "exp": now + 3660,
            "iat": now + 60,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
        });

        assert_claims_rejected(&claims);
    }

    #[test]
    fn token_with_exp_not_after_iat_is_rejected() {
        let now = current_timestamp().expect("clock should be valid");
        for (exp, iat) in [(now, now), (now - 1, now)] {
            let claims = json!({
                "sub": "1",
                "exp": exp,
                "iat": iat,
                "iss": JWT_ISSUER,
                "aud": JWT_AUDIENCE,
            });

            assert_claims_rejected(&claims);
        }
    }

    #[test]
    fn token_with_invalid_subject_is_rejected() {
        for sub in [
            json!(""),
            json!("0"),
            json!("-1"),
            json!("not-a-number"),
            json!("1.5"),
            json!(1),
            json!(null),
        ] {
            let mut claims = valid_claims_json();
            claims["sub"] = sub;

            assert_claims_rejected(&claims);
        }
    }

    #[test]
    fn weak_secret_and_zero_expiration_are_rejected() {
        assert!(matches!(
            JwtService::new("short", 3600),
            Err(JwtError::InvalidSecret)
        ));
        assert!(matches!(
            JwtService::new(SECRET, 0),
            Err(JwtError::InvalidExpiration)
        ));
    }

    #[test]
    fn jwt_service_enforces_expiration_range() {
        for secs in [1, 3600] {
            let service = JwtService::new(SECRET, secs).expect("expiration should be accepted");
            assert_eq!(service.expiration_secs(), secs);
        }
        for secs in [0, 3601, u64::MAX] {
            assert!(
                matches!(
                    JwtService::new(SECRET, secs),
                    Err(JwtError::InvalidExpiration)
                ),
                "expected {secs} to be rejected"
            );
        }
    }

    #[test]
    fn issue_token_at_rejects_lifetime_over_maximum() {
        let service = service();
        let now = current_timestamp().expect("clock should be valid");
        assert!(matches!(
            service.issue_token_at(1, now, now + 3601),
            Err(JwtError::InvalidToken)
        ));
        assert!(service.issue_token_at(1, now, now + 3600).is_ok());
    }

    #[test]
    fn decoder_accepts_maximum_lifetime_while_unexpired() {
        let service = service();
        let now = current_timestamp().expect("clock should be valid");
        let token = service
            .issue_token_at(1, now - 10, now + 3590)
            .expect("maximum-lifetime token should be issued");
        let claims = service
            .decode_token(&token)
            .expect("unexpired maximum-lifetime token should decode");

        assert_eq!(claims.expires_at - claims.issued_at, 3600);
    }

    #[test]
    fn decoder_accepts_one_second_lifetime_while_unexpired() {
        let service = service();
        let now = current_timestamp().expect("clock should be valid");
        let token = service
            .issue_token_at(1, now, now + 1)
            .expect("one-second token should be issued");
        let claims = service
            .decode_token(&token)
            .expect("unexpired one-second token should decode");

        assert_eq!(claims.expires_at - claims.issued_at, 1);
    }

    #[test]
    fn decoder_rejects_lifetime_over_maximum() {
        let service = service();
        let now = current_timestamp().expect("clock should be valid");
        let claims = Claims {
            sub: "1".to_string(),
            exp: now + 3601,
            iat: now,
            iss: JWT_ISSUER.to_string(),
            aud: JWT_AUDIENCE.to_string(),
        };
        let key = EncodingKey::from_secret(SECRET.as_bytes()).expect("key valid");
        let token = encode(&Header::new(Algorithm::HS256), &claims, &key)
            .expect("oversized-lifetime token generation should work");

        assert!(matches!(
            service.decode_token(&token),
            Err(JwtError::InvalidToken)
        ));
    }

    #[test]
    fn debug_output_redacts_keys() {
        let debug = format!("{:?}", service());
        assert!(!debug.contains(SECRET));
        assert!(debug.contains("<redacted>"));
    }
}
