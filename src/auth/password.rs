//! Argon2id password hashing and verification.
//!
//! `Argon2::default()` uses Argon2id v19 with the crate's recommended
//! parameters. `hash_password` generates a fresh 16-byte salt from the
//! operating system CSPRNG (via `getrandom`) for every call.

use std::{fmt, sync::Arc};

use argon2::{Algorithm, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use thiserror::Error;
use tokio::sync::Semaphore;

/// Errors produced while hashing or verifying passwords.
///
/// Variants intentionally carry no password or hash material so they are
/// safe to log and map to generic client errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PasswordError {
    #[error("failed to hash password")]
    Hash,

    #[error("password does not match")]
    Mismatch,

    /// A placeholder, malformed, or non-Argon2id stored hash.
    #[error("stored password hash is unusable")]
    UnusableHash,
}

/// Errors produced when scheduling blocking password work.
#[derive(Debug, Error)]
pub enum PasswordTaskError {
    /// The shared semaphore was closed and can no longer hand out permits.
    #[error("password work limiter is closed")]
    Closed,

    /// The blocking task panicked or could not be joined.
    #[error("blocking password task failed: {0}")]
    Join(#[source] tokio::task::JoinError),
}

/// Process-wide limit for concurrent Argon2 hash/verify operations.
///
/// Cloning this value shares the same semaphore. Each operation acquires
/// one permit asynchronously and moves that permit into the blocking
/// closure. This keeps the permit held until Argon2 really finishes, even
/// if the async caller is cancelled while `spawn_blocking` keeps running.
#[derive(Clone)]
pub struct Argon2Limiter {
    permits: Arc<Semaphore>,
}

impl fmt::Debug for Argon2Limiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Argon2Limiter")
            .field("available_permits", &self.permits.available_permits())
            .finish()
    }
}

impl Argon2Limiter {
    /// Create a limiter with at least one concurrent permit.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    /// Acquire capacity asynchronously, then run `task` on Tokio's blocking
    /// pool while the permit is owned by the blocking closure.
    pub async fn run_blocking<T, F>(&self, task: F) -> Result<T, PasswordTaskError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| PasswordTaskError::Closed)?;

        tokio::task::spawn_blocking(move || {
            // Hold the owned permit until the blocking closure finishes.
            // If the caller future is dropped, this closure still owns the
            // permit until the Argon2 work completes.
            let _permit = permit;
            task()
        })
        .await
        .map_err(PasswordTaskError::Join)
    }
}

/// Hash a plaintext password using Argon2id with a random per-password salt.
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|_| PasswordError::Hash)?;

    Ok(hash.to_string())
}

/// Verify a plaintext password against a stored Argon2id PHC string.
///
/// Placeholder values such as `!disabled-account:no-password-set`,
/// malformed PHC strings, and hashes produced with another algorithm
/// (for example Argon2i) are rejected as [`PasswordError::UnusableHash`].
/// They can never authenticate an account.
pub fn verify_password(password: &str, encoded_hash: &str) -> Result<(), PasswordError> {
    let parsed = PasswordHash::new(encoded_hash).map_err(|_| PasswordError::UnusableHash)?;

    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return Err(PasswordError::UnusableHash);
    }

    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|err| match err {
            argon2::password_hash::Error::PasswordInvalid => PasswordError::Mismatch,
            _ => PasswordError::UnusableHash,
        })
}

/// Spend approximately one Argon2 execution when an account is missing or
/// has an unusable hash, reducing timing differences during login.
pub fn dummy_verify(password: &str) {
    let _ = hash_password(password);
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll, Waker},
    };

    use argon2::{Params, Version};

    use super::*;

    const PASSWORD: &str = "StrongPassword123!";

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        future.poll(&mut context)
    }

    #[test]
    fn hashes_use_argon2id_with_random_salt() {
        let first = hash_password(PASSWORD).expect("hashing should succeed");
        let second = hash_password(PASSWORD).expect("hashing should succeed");

        assert!(first.starts_with("$argon2id$v=19$"));
        assert!(first.contains("$m=19456,t=2,p=1$"));
        assert_ne!(first, PASSWORD);
        assert_ne!(first, second, "each hash must use a fresh random salt");
    }

    #[test]
    fn correct_password_verifies_and_wrong_password_fails() {
        let hash = hash_password(PASSWORD).expect("hashing should succeed");

        assert_eq!(verify_password(PASSWORD, &hash), Ok(()));
        assert_eq!(
            verify_password("WrongPassword123!", &hash),
            Err(PasswordError::Mismatch)
        );
    }

    #[test]
    fn placeholder_and_malformed_hashes_are_unusable() {
        for stored in [
            "!disabled-account:no-password-set",
            "",
            "not-a-phc-string",
            "$argon2id$v=19$broken",
        ] {
            assert_eq!(
                verify_password(PASSWORD, stored),
                Err(PasswordError::UnusableHash),
                "expected {stored:?} to be rejected"
            );
        }
    }

    #[test]
    fn hashes_with_other_algorithms_are_rejected() {
        let argon2i = Argon2::new(Algorithm::Argon2i, Version::default(), Params::default());
        let hash = argon2i
            .hash_password(PASSWORD.as_bytes())
            .expect("argon2i hashing should succeed")
            .to_string();

        assert_eq!(
            verify_password(PASSWORD, &hash),
            Err(PasswordError::UnusableHash)
        );
    }

    #[tokio::test]
    async fn limiter_allows_configured_number_of_concurrent_tasks() {
        let limiter = Argon2Limiter::new(2);

        let (first_started_tx, first_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (first_release_tx, first_release_rx) = std::sync::mpsc::channel::<()>();
        let mut first = Box::pin(limiter.run_blocking(move || {
            first_started_tx
                .send(())
                .expect("first start receiver should exist");
            first_release_rx
                .recv()
                .expect("first release signal should arrive");
            1
        }));
        assert!(matches!(poll_once(first.as_mut()), Poll::Pending));
        assert_eq!(limiter.permits.available_permits(), 1);

        let (second_started_tx, second_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (second_release_tx, second_release_rx) = std::sync::mpsc::channel::<()>();
        let mut second = Box::pin(limiter.run_blocking(move || {
            second_started_tx
                .send(())
                .expect("second start receiver should exist");
            second_release_rx
                .recv()
                .expect("second release signal should arrive");
            2
        }));
        assert!(matches!(poll_once(second.as_mut()), Poll::Pending));
        assert_eq!(limiter.permits.available_permits(), 0);

        // Both blocking closures are now running concurrently. A third task
        // must stay pending with its closure unstarted until a permit frees.
        let (third_started_tx, mut third_started_rx) = tokio::sync::oneshot::channel::<()>();
        let mut third = Box::pin(limiter.run_blocking(move || {
            let _ = third_started_tx.send(());
            3
        }));
        assert!(matches!(poll_once(third.as_mut()), Poll::Pending));
        assert!(matches!(
            third_started_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(limiter.permits.available_permits(), 0);

        first_started_rx
            .await
            .expect("first blocking closure should start");
        second_started_rx
            .await
            .expect("second blocking closure should start");

        first_release_tx
            .send(())
            .expect("first blocking closure should be waiting");
        assert_eq!(first.await.expect("first blocking task should complete"), 1);

        // Releasing the first permit lets the queued third task run while the
        // second task still holds its own permit.
        assert_eq!(third.await.expect("third blocking task should complete"), 3);
        assert!(third_started_rx.await.is_ok());
        assert_eq!(limiter.permits.available_permits(), 1);

        second_release_tx
            .send(())
            .expect("second blocking closure should be waiting");
        assert_eq!(
            second.await.expect("second blocking task should complete"),
            2
        );
        assert_eq!(limiter.permits.available_permits(), 2);
    }

    #[tokio::test]
    async fn limiter_waits_when_permit_is_occupied_and_releases_after_completion() {
        let limiter = Argon2Limiter::new(1);
        let (first_started_tx, first_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let mut first = Box::pin(limiter.run_blocking(move || {
            first_started_tx
                .send(())
                .expect("first start receiver should exist");
            release_rx.recv().expect("release signal should arrive");
            10
        }));
        assert!(matches!(poll_once(first.as_mut()), Poll::Pending));
        first_started_rx
            .await
            .expect("first blocking closure should start");
        assert_eq!(limiter.permits.available_permits(), 0);

        let (second_started_tx, mut second_started_rx) = tokio::sync::oneshot::channel::<()>();
        let mut second = Box::pin(limiter.run_blocking(move || {
            let _ = second_started_tx.send(());
            20
        }));
        // Polling once proves the second future is waiting for the permit;
        // its closure cannot have started while the only permit is occupied.
        assert!(matches!(poll_once(second.as_mut()), Poll::Pending));
        assert!(matches!(
            second_started_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(limiter.permits.available_permits(), 0);

        release_tx
            .send(())
            .expect("first blocking closure should be waiting");
        assert_eq!(
            first.await.expect("first blocking task should complete"),
            10
        );
        assert_eq!(
            second.await.expect("second blocking task should complete"),
            20
        );
        assert!(second_started_rx.await.is_ok());
        assert_eq!(limiter.permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn closed_limiter_returns_error_without_panicking() {
        let limiter = Argon2Limiter::new(1);
        limiter.permits.close();

        let result = limiter.run_blocking(|| 1).await;
        assert!(matches!(result, Err(PasswordTaskError::Closed)));
    }

    #[tokio::test]
    async fn blocking_task_failure_returns_error_and_releases_permit() {
        let limiter = Argon2Limiter::new(1);
        assert_eq!(limiter.permits.available_permits(), 1);

        let failed = limiter
            .run_blocking(|| -> usize { panic!("simulated blocking failure") })
            .await;
        assert!(matches!(failed, Err(PasswordTaskError::Join(_))));
        assert_eq!(
            limiter.permits.available_permits(),
            1,
            "panic must drop the owned permit during unwinding"
        );

        let next = limiter
            .run_blocking(|| 7)
            .await
            .expect("permit should be available after failed task");
        assert_eq!(next, 7);
        assert_eq!(limiter.permits.available_permits(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_does_not_release_permit_while_blocking_work_continues() {
        let limiter = Argon2Limiter::new(1);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (finished_tx, mut finished_rx) = tokio::sync::oneshot::channel::<()>();

        let first_limiter = limiter.clone();
        let first_task = tokio::spawn(async move {
            first_limiter
                .run_blocking(move || {
                    started_tx.send(()).expect("start receiver should exist");
                    release_rx.recv().expect("release signal should arrive");
                    let _ = finished_tx.send(());
                })
                .await
        });

        started_rx
            .await
            .expect("first blocking closure should start");

        // Dropping the async caller must not return the permit while the
        // blocking closure is still running.
        first_task.abort();
        assert!(
            first_task
                .await
                .expect_err("aborted task should be cancelled")
                .is_cancelled()
        );
        assert_eq!(
            limiter.permits.available_permits(),
            0,
            "permit must remain owned by the still-running blocking closure"
        );
        assert!(matches!(
            finished_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));

        let (second_started_tx, mut second_started_rx) = tokio::sync::oneshot::channel::<()>();
        let mut second = Box::pin(limiter.run_blocking(move || {
            let _ = second_started_tx.send(());
            30
        }));
        assert!(matches!(poll_once(second.as_mut()), Poll::Pending));
        assert!(matches!(
            second_started_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(limiter.permits.available_permits(), 0);

        release_tx
            .send(())
            .expect("first blocking closure should be waiting");
        finished_rx
            .await
            .expect("first blocking closure should finish");
        assert_eq!(
            second.await.expect("second blocking task should complete"),
            30
        );
        assert!(second_started_rx.await.is_ok());
        assert_eq!(limiter.permits.available_permits(), 1);
    }
}
