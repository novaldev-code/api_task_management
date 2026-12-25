//! In-process, per-client-IP fixed-window rate limiting for auth endpoints.
//!
//! Limits are intentionally per process: restarting the application resets
//! counters, and multiple instances do not share state. The client key is
//! the immediate TCP peer address from Axum `ConnectInfo`, never a value
//! supplied through `X-Forwarded-For` or `X-Real-IP`. When connect info is
//! absent (for example in tests using a bare router), all such requests
//! share one conservative fallback bucket instead of creating an unbounded
//! set of keys.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::{ConnectInfo, Request, State, connect_info::MockConnectInfo},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tokio::time::Instant;

use crate::{
    config::AuthRateLimitConfig, config::RateLimitRule, errors::AppError, state::AppState,
};

/// Maximum number of distinct client IP entries kept in memory per limiter.
const MAX_TRACKED_CLIENTS: usize = 10_000;

/// Run expired-entry cleanup at least every this many checks.
const CLEANUP_INTERVAL_CHECKS: u64 = 256;

/// Result of consulting a limiter for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitOutcome {
    Allowed,
    Limited { retry_after_secs: u64 },
}

#[derive(Debug)]
struct WindowEntry {
    window_started: Instant,
    requests: u32,
}

#[derive(Debug, Default)]
struct LimiterState {
    entries: HashMap<IpAddr, WindowEntry>,
    checks_since_cleanup: u64,
}

/// Bounded fixed-window limiter keyed by client IP.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    max_requests: u32,
    window: Duration,
    max_entries: usize,
    state: Arc<Mutex<LimiterState>>,
}

impl RateLimiter {
    pub fn new(rule: RateLimitRule) -> Self {
        Self::with_max_entries(rule, MAX_TRACKED_CLIENTS)
    }

    fn with_max_entries(rule: RateLimitRule, max_entries: usize) -> Self {
        Self {
            max_requests: rule.max_requests.max(1),
            window: Duration::from_secs(rule.window_secs.max(1)),
            max_entries: max_entries.max(1),
            state: Arc::new(Mutex::new(LimiterState::default())),
        }
    }

    pub fn check(&self, client: IpAddr) -> RateLimitOutcome {
        self.check_at(client, Instant::now())
    }

    fn check_at(&self, client: IpAddr, now: Instant) -> RateLimitOutcome {
        // Recover a poisoned lock instead of panicking on request handling.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        state.checks_since_cleanup = state.checks_since_cleanup.wrapping_add(1);
        let needs_cleanup = state.checks_since_cleanup >= CLEANUP_INTERVAL_CHECKS
            || (state.entries.len() >= self.max_entries && !state.entries.contains_key(&client));

        if needs_cleanup {
            state.entries.retain(|_, entry| {
                now.saturating_duration_since(entry.window_started) < self.window
            });
            state.checks_since_cleanup = 0;
        }

        if !state.entries.contains_key(&client) && state.entries.len() >= self.max_entries {
            // Capacity is full with active windows. Fail closed for a new
            // client instead of evicting an active entry and granting a fresh
            // quota. Retry-After reflects the earliest window that will expire.
            let retry_after = state
                .entries
                .values()
                .map(|entry| {
                    self.window
                        .saturating_sub(now.saturating_duration_since(entry.window_started))
                })
                .min()
                .unwrap_or(self.window);
            return RateLimitOutcome::Limited {
                retry_after_secs: retry_after_secs(retry_after),
            };
        }

        let entry = state.entries.entry(client).or_insert_with(|| WindowEntry {
            window_started: now,
            requests: 0,
        });

        if now.saturating_duration_since(entry.window_started) >= self.window {
            entry.window_started = now;
            entry.requests = 0;
        }

        if entry.requests >= self.max_requests {
            let remaining = self
                .window
                .saturating_sub(now.saturating_duration_since(entry.window_started));
            return RateLimitOutcome::Limited {
                retry_after_secs: retry_after_secs(remaining),
            };
        }

        entry.requests = entry.requests.saturating_add(1);
        RateLimitOutcome::Allowed
    }
}

fn retry_after_secs(remaining: Duration) -> u64 {
    let mut secs = remaining.as_secs();
    if remaining.subsec_nanos() > 0 {
        secs = secs.saturating_add(1);
    }
    secs.max(1)
}

/// Separate limiter instances for login and registration.
#[derive(Debug, Clone)]
pub struct AuthRateLimiters {
    pub login: RateLimiter,
    pub register: RateLimiter,
}

impl AuthRateLimiters {
    pub fn new(config: AuthRateLimitConfig) -> Self {
        Self {
            login: RateLimiter::new(config.login),
            register: RateLimiter::new(config.register),
        }
    }
}

/// Middleware for `POST /api/v1/auth/login`.
pub async fn login_rate_limit(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    enforce(&state.auth_rate_limits.login, request, next).await
}

/// Middleware for `POST /api/v1/auth/register`.
pub async fn register_rate_limit(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    enforce(&state.auth_rate_limits.register, request, next).await
}

async fn enforce(limiter: &RateLimiter, request: Request, next: Next) -> Response {
    let client = client_ip(&request);

    match limiter.check(client) {
        RateLimitOutcome::Allowed => next.run(request).await,
        RateLimitOutcome::Limited { retry_after_secs } => {
            AppError::TooManyRequests { retry_after_secs }.into_response()
        }
    }
}

/// Use the actual peer address when available. Forwarding headers are
/// deliberately ignored so callers cannot spoof their limiter key.
fn client_ip(request: &Request) -> IpAddr {
    if let Some(ConnectInfo(addr)) = request.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip();
    }
    if let Some(MockConnectInfo(addr)) = request.extensions().get::<MockConnectInfo<SocketAddr>>() {
        return addr.ip();
    }
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(max_requests: u32, window_secs: u64) -> RateLimitRule {
        RateLimitRule {
            max_requests,
            window_secs,
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    #[tokio::test]
    async fn allows_limit_then_rejects_with_retry_after() {
        let limiter = RateLimiter::new(rule(2, 60));
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert_eq!(
            limiter.check_at(ip(1), now + Duration::from_secs(1)),
            RateLimitOutcome::Allowed
        );
        assert_eq!(
            limiter.check_at(ip(1), now + Duration::from_secs(2)),
            RateLimitOutcome::Limited {
                retry_after_secs: 58
            }
        );
    }

    #[tokio::test]
    async fn resets_after_window_expires() {
        let limiter = RateLimiter::new(rule(1, 60));
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert!(matches!(
            limiter.check_at(ip(1), now + Duration::from_secs(59)),
            RateLimitOutcome::Limited { .. }
        ));
        assert_eq!(
            limiter.check_at(ip(1), now + Duration::from_secs(60)),
            RateLimitOutcome::Allowed
        );
    }

    #[tokio::test]
    async fn distinct_clients_are_independent() {
        let limiter = RateLimiter::new(rule(1, 60));
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert!(matches!(
            limiter.check_at(ip(1), now),
            RateLimitOutcome::Limited { .. }
        ));
        assert_eq!(limiter.check_at(ip(2), now), RateLimitOutcome::Allowed);
    }

    #[tokio::test]
    async fn expired_entries_are_cleaned_up_when_capacity_is_reached() {
        let limiter = RateLimiter::with_max_entries(rule(5, 60), 2);
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert_eq!(limiter.check_at(ip(2), now), RateLimitOutcome::Allowed);
        assert_eq!(limiter.state.lock().unwrap().entries.len(), 2);

        assert_eq!(
            limiter.check_at(ip(3), now + Duration::from_secs(60)),
            RateLimitOutcome::Allowed
        );
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.entries.len(), 1);
        assert!(!state.entries.contains_key(&ip(1)));
        assert!(!state.entries.contains_key(&ip(2)));
        assert!(state.entries.contains_key(&ip(3)));
    }

    #[tokio::test]
    async fn active_entries_are_not_evicted_when_capacity_is_full() {
        let limiter = RateLimiter::with_max_entries(rule(1, 60), 2);
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert_eq!(
            limiter.check_at(ip(2), now + Duration::from_secs(1)),
            RateLimitOutcome::Allowed
        );

        let rejected = limiter.check_at(ip(3), now + Duration::from_secs(2));
        assert!(matches!(rejected, RateLimitOutcome::Limited { .. }));

        let state = limiter.state.lock().unwrap();
        assert_eq!(state.entries.len(), 2);
        assert!(state.entries.contains_key(&ip(1)));
        assert!(state.entries.contains_key(&ip(2)));
        assert!(!state.entries.contains_key(&ip(3)));
    }

    #[tokio::test]
    async fn new_client_rejection_reports_earliest_window_expiry() {
        let limiter = RateLimiter::with_max_entries(rule(1, 60), 2);
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert_eq!(
            limiter.check_at(ip(2), now + Duration::from_secs(10)),
            RateLimitOutcome::Allowed
        );

        // ip(1) expires at now+60, ip(2) at now+70. At now+20 the earliest
        // capacity release is 40 seconds away.
        assert_eq!(
            limiter.check_at(ip(3), now + Duration::from_secs(20)),
            RateLimitOutcome::Limited {
                retry_after_secs: 40
            }
        );
    }

    #[tokio::test]
    async fn existing_client_still_enforces_limit_after_new_client_is_rejected() {
        let limiter = RateLimiter::with_max_entries(rule(1, 60), 1);
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert!(matches!(
            limiter.check_at(ip(2), now + Duration::from_secs(1)),
            RateLimitOutcome::Limited { .. }
        ));
        assert_eq!(
            limiter.check_at(ip(1), now + Duration::from_secs(2)),
            RateLimitOutcome::Limited {
                retry_after_secs: 58
            }
        );

        let state = limiter.state.lock().unwrap();
        assert_eq!(state.entries.len(), 1);
        assert!(state.entries.contains_key(&ip(1)));
        assert!(!state.entries.contains_key(&ip(2)));
    }

    #[tokio::test]
    async fn new_client_is_accepted_after_entries_expire_and_cleanup_runs() {
        let limiter = RateLimiter::with_max_entries(rule(1, 60), 1);
        let now = Instant::now();

        assert_eq!(limiter.check_at(ip(1), now), RateLimitOutcome::Allowed);
        assert!(matches!(
            limiter.check_at(ip(2), now + Duration::from_secs(10)),
            RateLimitOutcome::Limited {
                retry_after_secs: 50
            }
        ));

        assert_eq!(
            limiter.check_at(ip(2), now + Duration::from_secs(60)),
            RateLimitOutcome::Allowed
        );
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.entries.len(), 1);
        assert!(!state.entries.contains_key(&ip(1)));
        assert!(state.entries.contains_key(&ip(2)));
    }

    #[tokio::test]
    async fn entry_count_never_exceeds_capacity_under_many_clients() {
        let limiter = RateLimiter::with_max_entries(rule(1, 60), 3);
        let now = Instant::now();

        for last in 1..=10 {
            let outcome = limiter.check_at(ip(last), now);
            if last <= 3 {
                assert_eq!(outcome, RateLimitOutcome::Allowed);
            } else {
                assert!(
                    matches!(outcome, RateLimitOutcome::Limited { retry_after_secs } if retry_after_secs > 0),
                    "client {last} should be rejected fail-closed"
                );
            }
            assert!(limiter.state.lock().unwrap().entries.len() <= 3);
        }

        let state = limiter.state.lock().unwrap();
        assert_eq!(state.entries.len(), 3);
        for last in 1..=3 {
            assert!(state.entries.contains_key(&ip(last)));
        }
        for last in 4..=10 {
            assert!(!state.entries.contains_key(&ip(last)));
        }
    }

    #[test]
    fn retry_after_is_ceiling_and_never_zero() {
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1001)), 2);
        assert_eq!(retry_after_secs(Duration::from_secs(5)), 5);
    }
}
