//! A read/write lock with the small part of `tokio::sync::Mutex`'s API the
//! daemon uses. `lock` keeps meaning the exclusive hold; `read` is the
//! shared hold read-only requests use so they do not queue behind one slow
//! network read.

use std::sync::Arc;

#[cfg(test)]
use tokio::sync::OwnedRwLockWriteGuard;
use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};

pub(crate) struct RwMutex<T> {
    inner: Arc<RwLock<T>>,
}

impl<T> RwMutex<T> {
    pub(crate) fn new(value: T) -> Self {
        Self {
            inner: Arc::new(RwLock::new(value)),
        }
    }

    /// The exclusive hold, for syncs and writes.
    pub(crate) async fn lock(&self) -> RwLockWriteGuard<'_, T> {
        self.inner.write().await
    }

    /// Tries the exclusive hold.
    pub(crate) fn try_lock(&self) -> Result<RwLockWriteGuard<'_, T>, TryLockError> {
        self.inner.try_write()
    }

    /// Tries the shared hold.
    pub(crate) fn try_read(&self) -> Result<RwLockReadGuard<'_, T>, TryLockError> {
        self.inner.try_read()
    }

    /// The shared hold, for reads that never mutate the vault.
    pub(crate) async fn read(&self) -> RwLockReadGuard<'_, T> {
        self.inner.read().await
    }

    /// The exclusive hold, owned for tests that move it into a task.
    #[cfg(test)]
    pub(crate) async fn lock_owned(self: Arc<Self>) -> OwnedRwLockWriteGuard<T> {
        Arc::clone(&self.inner).write_owned().await
    }
}
