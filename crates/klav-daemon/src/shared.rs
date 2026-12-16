//! A reader-preferring read/write lock with the small part of
//! `tokio::sync::Mutex`'s API the daemon uses. `lock` keeps meaning the
//! exclusive hold; `read` is the shared hold read-only requests use so
//! neither a slow network read nor a writer waiting behind it queues the
//! vault's local reads.
//!
//! Writers never await the inner `RwLock`: they serialize on `writers`
//! and only try the inner lock once no reader holds it. That is what keeps
//! a waiting writer from turning the inner lock's writer-preferring queue
//! into a barrier for later readers. No `unsafe`; the waking below uses
//! only `tokio::sync::Notify`. Network polls join the writers' queue just
//! for admission, so they can overlap without starving a pending decision.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use tokio::sync::{MutexGuard, Notify, RwLock, RwLockReadGuard, RwLockWriteGuard};
#[cfg(test)]
use tokio::sync::{OwnedMutexGuard, OwnedRwLockWriteGuard};

/// Immediate acquisition failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TryLockError;

pub(crate) struct RwMutex<T> {
    inner: Arc<RwLock<T>>,
    writers: Arc<tokio::sync::Mutex<()>>,
    idle: Arc<Notify>,
}

/// The shared hold. Dropping the inner read guard comes before the
/// notification, so a writer that wakes can really take the write side.
pub(crate) struct ReadGuard<'a, T> {
    guard: Option<RwLockReadGuard<'a, T>>,
    idle: &'a Notify,
}

impl<T> Deref for ReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("read guard held")
    }
}

impl<T> Drop for ReadGuard<'_, T> {
    fn drop(&mut self) {
        drop(self.guard.take());
        self.idle.notify_one();
    }
}

/// The exclusive hold. `guard` is declared before `_writer`, so it drops
/// first and the next writer never takes the serializer while the inner
/// write side is still held.
pub(crate) struct WriteGuard<'a, T> {
    guard: RwLockWriteGuard<'a, T>,
    _writer: MutexGuard<'a, ()>,
}

impl<T> Deref for WriteGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> DerefMut for WriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> RwMutex<T> {
    pub(crate) fn new(value: T) -> Self {
        Self {
            inner: Arc::new(RwLock::new(value)),
            writers: Arc::new(tokio::sync::Mutex::new(())),
            idle: Arc::new(Notify::new()),
        }
    }

    /// The exclusive hold, for syncs and writes. Writers serialize first,
    /// then poll the inner lock only with `try_write`, so a waiting writer
    /// never blocks later readers in the inner lock's write queue.
    pub(crate) async fn lock(&self) -> WriteGuard<'_, T> {
        let writer = self.writers.lock().await;
        let guard = loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Ok(guard) = self.inner.try_write() {
                break guard;
            }
            notified.await;
        };
        WriteGuard {
            guard,
            _writer: writer,
        }
    }

    /// Tries the exclusive hold.
    pub(crate) fn try_lock(&self) -> Result<WriteGuard<'_, T>, TryLockError> {
        let writer = self.writers.try_lock().map_err(|_| TryLockError)?;
        let guard = self.inner.try_write().map_err(|_| TryLockError)?;
        Ok(WriteGuard {
            guard,
            _writer: writer,
        })
    }

    /// Tries the shared hold.
    pub(crate) fn try_read(&self) -> Result<ReadGuard<'_, T>, TryLockError> {
        Ok(ReadGuard {
            guard: Some(self.inner.try_read().map_err(|_| TryLockError)?),
            idle: &self.idle,
        })
    }

    /// The shared hold, for reads that never mutate the vault.
    pub(crate) async fn read(&self) -> ReadGuard<'_, T> {
        ReadGuard {
            guard: Some(self.inner.read().await),
            idle: &self.idle,
        }
    }

    /// Wait behind earlier writers, then release the queue as soon as we
    /// have the shared hold. No queue guard lives across network I/O.
    pub(crate) async fn read_for_poll(&self) -> ReadGuard<'_, T> {
        let _turn = self.writers.lock().await;
        self.read().await
    }

    /// The exclusive hold, owned for tests that move it into a task.
    #[cfg(test)]
    pub(crate) async fn lock_owned(self: Arc<Self>) -> OwnedWriteGuard<T> {
        let writer = Arc::clone(&self.writers).lock_owned().await;
        let guard = loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Ok(guard) = Arc::clone(&self.inner).try_write_owned() {
                break guard;
            }
            notified.await;
        };
        OwnedWriteGuard {
            guard,
            _writer: writer,
        }
    }
}

/// [`WriteGuard`], owned for tests.
#[cfg(test)]
pub(crate) struct OwnedWriteGuard<T> {
    guard: OwnedRwLockWriteGuard<T>,
    _writer: OwnedMutexGuard<()>,
}

#[cfg(test)]
impl<T> Deref for OwnedWriteGuard<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

#[cfg(test)]
impl<T> DerefMut for OwnedWriteGuard<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Poll once, without giving up a pending waiter's position in the queue.
    async fn ready<F: Future>(f: std::pin::Pin<&mut F>) -> Option<F::Output> {
        tokio::select! {
            biased;
            value = f => Some(value),
            () = std::future::ready(()) => None,
        }
    }

    #[tokio::test]
    async fn overlapping_polls_yield_to_a_decision_then_see_its_result() {
        let session = RwMutex::new(false);
        let first = session.read_for_poll().await;
        let mut second = std::pin::pin!(session.read_for_poll());
        let second = ready(second.as_mut()).await.expect("polls can overlap");
        let mut decision = std::pin::pin!(session.lock());
        assert!(ready(decision.as_mut()).await.is_none());
        let mut next = std::pin::pin!(session.read_for_poll());
        assert!(ready(next.as_mut()).await.is_none());
        assert!(!*session.try_read().expect("local reads still work"));
        drop(first);
        assert!(ready(decision.as_mut()).await.is_none());
        drop(second);
        assert!(ready(next.as_mut()).await.is_none());
        let mut write = ready(decision.as_mut())
            .await
            .expect("decision gets a turn");
        *write = true;
        drop(write);
        assert!(*ready(next.as_mut()).await.expect("poll resumes"));
    }
}
