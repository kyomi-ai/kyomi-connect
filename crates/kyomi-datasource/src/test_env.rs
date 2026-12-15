//! Crate-wide serialization for tests that mutate process environment variables.
//!
//! This crate is edition 2024, where `std::env::set_var` / `remove_var` are
//! `unsafe`: concurrent `setenv`/`getenv` from two threads is undefined
//! behaviour regardless of which keys are involved, so a lock scoped to one
//! variable or one module does not make it sound. [`EnvVarGuard`] is the one
//! mutex every env-mutating test in this crate shares. Acquire it, make the
//! mutations with [`set`] / [`remove`], and let it drop: the prior value of
//! every key it touched is restored, including on panic.
//!
//! This discharges the writer half of `set_var`'s contract only. Another test
//! in the same parallel test binary may still *read* the environment while a
//! guard holds the lock; that gap is accepted rather than forcing
//! `--test-threads=1` on the whole binary. Tests that depend on the
//! environment take the guard even when they only read, which closes it for
//! them.
//!
//! [`set`]: EnvVarGuard::set
//! [`remove`]: EnvVarGuard::remove

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

fn lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// RAII guard holding the single crate-wide env-mutation mutex.
#[must_use]
pub(crate) struct EnvVarGuard {
    _lock: MutexGuard<'static, ()>,
    /// Prior value of each touched key, captured on first touch only.
    saved: HashMap<String, Option<String>>,
}

impl EnvVarGuard {
    /// Acquire the shared lock, blocking until any other guard is dropped. A
    /// poisoned lock is still usable: it protects `()`.
    pub(crate) fn acquire() -> Self {
        let guard = lock().lock().unwrap_or_else(|e| e.into_inner());
        Self {
            _lock: guard,
            saved: HashMap::new(),
        }
    }

    /// Set `key` to `value` for the lifetime of this guard.
    #[cfg(feature = "bigquery")]
    pub(crate) fn set(mut self, key: &str, value: &str) -> Self {
        self.record_prior(key);
        // SAFETY: `_lock` is held for this guard's whole lifetime and every
        // env-mutating test acquires it first, so no other mutator races this
        // call. Concurrent readers elsewhere are the accepted gap in the
        // module docs.
        unsafe { std::env::set_var(key, value) };
        self
    }

    /// Remove `key` for the lifetime of this guard.
    pub(crate) fn remove(mut self, key: &str) -> Self {
        self.record_prior(key);
        // SAFETY: as in `set`.
        unsafe { std::env::remove_var(key) };
        self
    }

    fn record_prior(&mut self, key: &str) {
        self.saved
            .entry(key.to_string())
            .or_insert_with(|| std::env::var(key).ok());
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        for (key, prev) in self.saved.drain() {
            // SAFETY: as in `set`; the lock is held until the end of `drop`.
            unsafe {
                match prev {
                    Some(v) => std::env::set_var(&key, v),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }
}
