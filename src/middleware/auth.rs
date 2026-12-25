//! Axum extractor for `Authorization: Bearer <token>`.
//!
//! Implementing [`FromRequestParts`] lets handlers declare
//! `user: AuthenticatedUser` as an argument. Axum runs the extractor before
//! the handler body, so missing or invalid credentials never reach handler
//! logic.

use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts},
};

use crate::{auth::AuthenticatedUser, errors::AppError, state::AppState};

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get(header::AUTHORIZATION)
            .ok_or_else(missing_token)?
            .to_str()
            .map_err(|_| invalid_header())?;

        let token = parse_bearer_token(value).ok_or_else(invalid_header)?;

        // Verifies signature/claims and loads the current account row so
        // deleted accounts and time-of-check role changes are handled.
        state.auth.authenticate_token(token).await
    }
}

fn parse_bearer_token(value: &str) -> Option<&str> {
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;

    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }

    Some(token)
}

fn missing_token() -> AppError {
    AppError::Unauthorized("Authentication required".to_string())
}

fn invalid_header() -> AppError {
    AppError::Unauthorized("Invalid authorization header".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_bearer_header() {
        assert_eq!(
            parse_bearer_token("Bearer abc.def.ghi"),
            Some("abc.def.ghi")
        );
        assert_eq!(parse_bearer_token("bearer token"), Some("token"));
    }

    #[test]
    fn rejects_malformed_bearer_headers() {
        for value in [
            "",
            "Bearer",
            "Bearer ",
            "Basic dXNlcjpwYXNz",
            "Token abc",
            "Bearer one two",
        ] {
            assert_eq!(
                parse_bearer_token(value),
                None,
                "expected {value:?} to be rejected"
            );
        }
    }
}
