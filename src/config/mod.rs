//! Application configuration loaded from environment variables.

use std::{env, ffi::OsString, fmt};

use thiserror::Error;

const DEFAULT_APP_NAME: &str = "task-management-api";
const DEFAULT_APP_HOST: &str = "127.0.0.1";
const DEFAULT_APP_PORT: u16 = 3000;
const DEFAULT_JWT_EXPIRATION_SECS: u64 = 3600;

/// Maximum accepted access-token lifetime in seconds.
pub const MAX_JWT_EXPIRATION_SECS: u64 = 3600;

/// Conservative development defaults for authentication rate limiting.
pub const DEFAULT_LOGIN_RATE_LIMIT_MAX: u32 = 10;
pub const DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const DEFAULT_REGISTER_RATE_LIMIT_MAX: u32 = 10;
pub const DEFAULT_REGISTER_RATE_LIMIT_WINDOW_SECS: u64 = 600;

/// Default maximum number of concurrent Argon2 operations per process.
pub const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 2;

/// Minimum length (in bytes) accepted for the HS256 signing secret.
pub const MIN_JWT_SECRET_LENGTH: usize = 32;

/// One fixed-window rate limit rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitRule {
    pub max_requests: u32,
    pub window_secs: u64,
}

/// Independent rate limit rules for login and registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthRateLimitConfig {
    pub login: RateLimitRule,
    pub register: RateLimitRule,
}

impl Default for AuthRateLimitConfig {
    fn default() -> Self {
        Self {
            login: RateLimitRule {
                max_requests: DEFAULT_LOGIN_RATE_LIMIT_MAX,
                window_secs: DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS,
            },
            register: RateLimitRule {
                max_requests: DEFAULT_REGISTER_RATE_LIMIT_MAX,
                window_secs: DEFAULT_REGISTER_RATE_LIMIT_WINDOW_SECS,
            },
        }
    }
}

impl AuthRateLimitConfig {
    /// Load rate limit settings from environment variables, applying the
    /// documented development defaults when a variable is absent.
    pub fn from_env() -> Result<Self, ConfigError> {
        Ok(Self {
            login: RateLimitRule {
                max_requests: parse_positive_u32_env(
                    "AUTH_LOGIN_RATE_LIMIT_MAX",
                    DEFAULT_LOGIN_RATE_LIMIT_MAX,
                )?,
                window_secs: parse_positive_u64_env(
                    "AUTH_LOGIN_RATE_LIMIT_WINDOW_SECS",
                    DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECS,
                )?,
            },
            register: RateLimitRule {
                max_requests: parse_positive_u32_env(
                    "AUTH_REGISTER_RATE_LIMIT_MAX",
                    DEFAULT_REGISTER_RATE_LIMIT_MAX,
                )?,
                window_secs: parse_positive_u64_env(
                    "AUTH_REGISTER_RATE_LIMIT_WINDOW_SECS",
                    DEFAULT_REGISTER_RATE_LIMIT_WINDOW_SECS,
                )?,
            },
        })
    }
}

fn parse_positive_u32_env(name: &'static str, default: u32) -> Result<u32, ConfigError> {
    let raw = match env::var(name) {
        Ok(raw) => raw,
        Err(env::VarError::NotPresent) => return Ok(default),
        Err(err) => {
            return Err(ConfigError::InvalidValue {
                name,
                reason: err.to_string(),
            });
        }
    };

    let parsed = raw
        .trim()
        .parse::<u32>()
        .map_err(|err| ConfigError::InvalidValue {
            name,
            reason: err.to_string(),
        })?;
    if parsed == 0 {
        return Err(ConfigError::InvalidValue {
            name,
            reason: "must be greater than zero".to_string(),
        });
    }
    Ok(parsed)
}

fn parse_positive_u64_env(name: &'static str, default: u64) -> Result<u64, ConfigError> {
    let raw = match env::var(name) {
        Ok(raw) => raw,
        Err(env::VarError::NotPresent) => return Ok(default),
        Err(err) => {
            return Err(ConfigError::InvalidValue {
                name,
                reason: err.to_string(),
            });
        }
    };

    let parsed = raw
        .trim()
        .parse::<u64>()
        .map_err(|err| ConfigError::InvalidValue {
            name,
            reason: err.to_string(),
        })?;
    if parsed == 0 {
        return Err(ConfigError::InvalidValue {
            name,
            reason: "must be greater than zero".to_string(),
        });
    }
    Ok(parsed)
}

fn parse_positive_usize_env(name: &'static str, default: usize) -> Result<usize, ConfigError> {
    let raw = match env::var(name) {
        Ok(raw) => raw,
        Err(env::VarError::NotPresent) => return Ok(default),
        Err(err) => {
            return Err(ConfigError::InvalidValue {
                name,
                reason: err.to_string(),
            });
        }
    };

    let parsed = raw
        .trim()
        .parse::<usize>()
        .map_err(|err| ConfigError::InvalidValue {
            name,
            reason: err.to_string(),
        })?;
    if parsed == 0 {
        return Err(ConfigError::InvalidValue {
            name,
            reason: "must be greater than zero".to_string(),
        });
    }
    Ok(parsed)
}

fn parse_jwt_expiration_secs(raw: Option<OsString>) -> Result<u64, ConfigError> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_JWT_EXPIRATION_SECS);
    };
    let raw = raw.into_string().map_err(|_| ConfigError::InvalidValue {
        name: "JWT_EXPIRATION",
        reason: "must be valid Unicode".to_string(),
    })?;
    let parsed = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| ConfigError::InvalidValue {
            name: "JWT_EXPIRATION",
            reason: format!("must be an integer between 1 and {MAX_JWT_EXPIRATION_SECS}"),
        })?;
    validate_jwt_expiration_secs(parsed)
}

fn validate_jwt_expiration_secs(expiration_secs: u64) -> Result<u64, ConfigError> {
    if !(1..=MAX_JWT_EXPIRATION_SECS).contains(&expiration_secs) {
        return Err(ConfigError::InvalidValue {
            name: "JWT_EXPIRATION",
            reason: format!("must be between 1 and {MAX_JWT_EXPIRATION_SECS} seconds"),
        });
    }
    Ok(expiration_secs)
}

/// Errors that can happen while loading configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("required environment variable {name} is missing")]
    Missing { name: &'static str },

    #[error("environment variable {name} is invalid: {reason}")]
    InvalidValue { name: &'static str, reason: String },
}

/// JWT settings. `secret` is private and redacted from `Debug` output.
#[derive(Clone)]
pub struct JwtConfig {
    secret: String,
    expiration_secs: u64,
}

impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret", &"<redacted>")
            .field("expiration_secs", &self.expiration_secs)
            .finish()
    }
}

impl JwtConfig {
    /// Load JWT settings from `JWT_SECRET` and `JWT_EXPIRATION`.
    ///
    /// `JWT_SECRET` is required and must be strong enough for HS256.
    /// `JWT_EXPIRATION` defaults to 3600 seconds when absent and must be
    /// between 1 and 3600 seconds when present.
    pub fn from_env() -> Result<Self, ConfigError> {
        let secret =
            env::var("JWT_SECRET").map_err(|_| ConfigError::Missing { name: "JWT_SECRET" })?;
        validate_jwt_secret(&secret)?;

        let expiration_secs = parse_jwt_expiration_secs(env::var_os("JWT_EXPIRATION"))?;

        Ok(Self {
            secret,
            expiration_secs,
        })
    }

    /// Build JWT configuration programmatically, applying the same
    /// validation as environment loading.
    pub fn new(secret: impl Into<String>, expiration_secs: u64) -> Result<Self, ConfigError> {
        let secret = secret.into();
        validate_jwt_secret(&secret)?;
        let expiration_secs = validate_jwt_expiration_secs(expiration_secs)?;
        Ok(Self {
            secret,
            expiration_secs,
        })
    }

    /// Raw signing secret. Callers must not log or serialize it.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// Token lifetime in seconds, also returned as `expires_in`.
    pub fn expiration_secs(&self) -> u64 {
        self.expiration_secs
    }
}

/// Reject empty, short, low-diversity, or obvious placeholder secrets.
pub fn validate_jwt_secret(secret: &str) -> Result<(), ConfigError> {
    if secret.len() < MIN_JWT_SECRET_LENGTH {
        return Err(ConfigError::InvalidValue {
            name: "JWT_SECRET",
            reason: format!("must be at least {MIN_JWT_SECRET_LENGTH} bytes long"),
        });
    }

    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for byte in secret.bytes() {
        let slot = &mut seen[usize::from(byte)];
        if !*slot {
            *slot = true;
            distinct += 1;
        }
    }
    if distinct < 12 {
        return Err(ConfigError::InvalidValue {
            name: "JWT_SECRET",
            reason: "does not have enough entropy (use at least 12 distinct characters)"
                .to_string(),
        });
    }

    let lowercase = secret.to_ascii_lowercase();
    if [
        "change_me",
        "changeme",
        "replace_me",
        "replace_with",
        "your_secret",
    ]
    .iter()
    .any(|marker| lowercase.contains(marker))
    {
        return Err(ConfigError::InvalidValue {
            name: "JWT_SECRET",
            reason: "must not use a placeholder value".to_string(),
        });
    }

    Ok(())
}

/// Runtime configuration for the HTTP server, database, and JWT auth.
///
/// `Debug` is implemented manually so `database_url` (which contains
/// credentials) and the JWT secret are never printed in logs.
#[derive(Clone)]
pub struct Config {
    pub app_name: String,
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub jwt: JwtConfig,
    pub auth_rate_limit: AuthRateLimitConfig,
    pub argon2_max_concurrency: usize,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("app_name", &self.app_name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database_url", &"<redacted>")
            .field("jwt", &self.jwt)
            .field("auth_rate_limit", &self.auth_rate_limit)
            .field("argon2_max_concurrency", &self.argon2_max_concurrency)
            .finish()
    }
}

impl Config {
    /// Load configuration from the process environment.
    ///
    /// Missing optional variables fall back to safe defaults, while
    /// malformed or missing required values return an error instead of
    /// panicking.
    pub fn from_env() -> Result<Self, ConfigError> {
        let app_name = env::var("APP_NAME").unwrap_or_else(|_| DEFAULT_APP_NAME.to_string());
        let host = env::var("APP_HOST").unwrap_or_else(|_| DEFAULT_APP_HOST.to_string());

        let port = match env::var("APP_PORT") {
            Ok(raw) => raw
                .trim()
                .parse::<u16>()
                .map_err(|err| ConfigError::InvalidValue {
                    name: "APP_PORT",
                    reason: err.to_string(),
                })?,
            Err(_) => DEFAULT_APP_PORT,
        };

        if host.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                name: "APP_HOST",
                reason: "must not be empty".to_string(),
            });
        }

        let database_url = env::var("DATABASE_URL").map_err(|_| ConfigError::Missing {
            name: "DATABASE_URL",
        })?;

        if database_url.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                name: "DATABASE_URL",
                reason: "must not be empty".to_string(),
            });
        }

        let jwt = JwtConfig::from_env()?;
        let auth_rate_limit = AuthRateLimitConfig::from_env()?;
        let argon2_max_concurrency = parse_positive_usize_env(
            "AUTH_ARGON2_MAX_CONCURRENCY",
            DEFAULT_ARGON2_MAX_CONCURRENCY,
        )?;

        Ok(Self {
            app_name,
            host,
            port,
            database_url,
            jwt,
            auth_rate_limit,
            argon2_max_concurrency,
        })
    }

    /// Address the server will bind to, for example `127.0.0.1:3000`.
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SECRET: &str = "Q7mN2vX9pL4cR8sT1wY6zB3kF5hJ0gD2";

    #[test]
    fn valid_secret_is_accepted() {
        assert!(validate_jwt_secret(VALID_SECRET).is_ok());
    }

    #[test]
    fn weak_secrets_are_rejected() {
        for secret in [
            "",
            "short-secret",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "abcdefghabcdefghabcdefghabcdefgh",
            "change_me_change_me_change_me_change_me",
            "replace_with_a_random_secret_for_production",
        ] {
            assert!(
                validate_jwt_secret(secret).is_err(),
                "expected weak secret to be rejected"
            );
        }
    }

    #[test]
    fn secret_length_boundary_is_enforced() {
        let too_short = "Abcdefghijklmnopqrstuvwxyz01234";
        let minimum = "Abcdefghijklmnopqrstuvwxyz012345";
        assert_eq!(too_short.len(), 31);
        assert_eq!(minimum.len(), 32);

        assert!(validate_jwt_secret(too_short).is_err());
        assert!(validate_jwt_secret(minimum).is_ok());
    }

    #[test]
    fn secret_distinct_character_boundary_is_enforced() {
        let too_few = "abcdefghijkabcdefghijkabcdefghijk";
        let minimum = "abcdefghijklabcdefghijklabcdefghijkl";
        assert_eq!(too_few.len(), 33);
        assert_eq!(minimum.len(), 36);

        assert!(validate_jwt_secret(too_few).is_err());
        assert!(validate_jwt_secret(minimum).is_ok());
    }

    #[test]
    fn placeholder_secret_detection_is_case_insensitive() {
        let secret = "CHANGE_ME_AND_ROTATE_THIS_VALUE_12345";
        assert!(secret.len() >= MIN_JWT_SECRET_LENGTH);

        let err = validate_jwt_secret(secret).expect_err("placeholder should be rejected");
        assert!(err.to_string().contains("placeholder"));
    }

    #[test]
    fn secret_validation_errors_do_not_echo_the_secret() {
        for (label, secret) in [
            ("too_short", "short-secret"),
            ("low_diversity", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("placeholder", "replace_with_a_random_secret_for_production"),
        ] {
            let err = validate_jwt_secret(secret).expect_err("expected secret to be rejected");
            assert!(
                !err.to_string().contains(secret),
                "{label} validation error must not include the secret"
            );
        }
    }

    #[test]
    fn jwt_expiration_must_be_positive() {
        assert!(JwtConfig::new(VALID_SECRET, 0).is_err());
        assert!(JwtConfig::new(VALID_SECRET, 3600).is_ok());
    }

    #[test]
    fn jwt_expiration_defaults_to_3600_when_absent() {
        let parsed = parse_jwt_expiration_secs(None).expect("absence should use the default");
        assert_eq!(parsed, 3600);
    }

    #[test]
    fn jwt_expiration_accepts_range_and_surrounding_whitespace() {
        for (raw, expected) in [("1", 1), ("3600", 3600), (" 1 ", 1), ("\t3600\n", 3600)] {
            let parsed = parse_jwt_expiration_secs(Some(OsString::from(raw)))
                .expect("valid expiration should be accepted");
            assert_eq!(parsed, expected, "raw value {raw:?}");
        }
    }

    #[test]
    fn jwt_expiration_rejects_invalid_values() {
        for raw in ["", "   ", "abc", "-1", "1.5", "3600.0"] {
            assert!(
                parse_jwt_expiration_secs(Some(OsString::from(raw))).is_err(),
                "expected {raw:?} to be rejected"
            );
        }
        for value in [0, 3601, u64::MAX] {
            assert!(
                parse_jwt_expiration_secs(Some(OsString::from(value.to_string()))).is_err(),
                "expected {value} to be rejected"
            );
        }
        let overflow = "18446744073709551616";
        assert!(
            parse_jwt_expiration_secs(Some(OsString::from(overflow))).is_err(),
            "expected numeric overflow to be rejected"
        );
    }

    #[test]
    fn jwt_expiration_errors_do_not_echo_the_raw_value() {
        let raw = "not-a-number-secret-value";
        let err = parse_jwt_expiration_secs(Some(OsString::from(raw)))
            .expect_err("invalid value should be rejected");
        assert!(!err.to_string().contains(raw));
    }

    #[cfg(unix)]
    #[test]
    fn jwt_expiration_rejects_non_unicode() {
        use std::os::unix::ffi::OsStringExt;

        let raw = OsString::from_vec(vec![0xff]);
        assert!(parse_jwt_expiration_secs(Some(raw)).is_err());
    }

    #[test]
    fn jwt_config_new_validates_expiration_range() {
        for secs in [1, 3600] {
            assert!(
                JwtConfig::new(VALID_SECRET, secs).is_ok(),
                "expected {secs} to be accepted"
            );
        }
        for secs in [0, 3601, u64::MAX] {
            assert!(
                JwtConfig::new(VALID_SECRET, secs).is_err(),
                "expected {secs} to be rejected"
            );
        }
    }

    #[test]
    fn auth_rate_limit_defaults_are_positive_and_independent() {
        let config = AuthRateLimitConfig::default();
        assert!(config.login.max_requests > 0);
        assert!(config.login.window_secs > 0);
        assert!(config.register.max_requests > 0);
        assert!(config.register.window_secs > 0);
        assert_ne!(config.login.window_secs, config.register.window_secs);
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let config = Config {
            app_name: "task-management-api".to_string(),
            host: "127.0.0.1".to_string(),
            port: 3000,
            database_url: "postgres://user:super-secret-db-password@localhost/db".to_string(),
            jwt: JwtConfig::new(VALID_SECRET, 3600).expect("secret should be valid"),
            auth_rate_limit: AuthRateLimitConfig::default(),
            argon2_max_concurrency: DEFAULT_ARGON2_MAX_CONCURRENCY,
        };

        let debug = format!("{config:?}");
        assert!(!debug.contains(VALID_SECRET));
        assert!(!debug.contains("super-secret-db-password"));
        assert!(debug.contains("<redacted>"));
    }
}
