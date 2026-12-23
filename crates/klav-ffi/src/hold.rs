//! How [`crate::KlavCore`]'s calls share the unlocked account. Every call
//! used to take the account for itself, network included: a sync, the
//! audit log or a poll of Requests waiting on a slow server held up search,
//! copy and show until it answered (the slow-network regression of
//! 2026-12-18).
//!
//! The rules are those of `klavd`'s session (its `shared.rs`), for calls
//! that block their thread:
//!
//! - Reads share the value ([`Hold::read`]) and never wait for one
//!   another, nor for a writer that waits for one of them to let go: a
//!   writer never queues in the inner lock, it tries it and waits for a
//!   read to end before trying again ([`Hold::write`]).
//! - Writers go one at a time. The person's writes ([`Queue::person`])
//!   also hold the polls' turn, so a network read that comes after one
//!   waits for it ([`Queue::admit`]) and overlapping polls never starve a
//!   decision. A sync applying what it fetched ([`Queue::quiet`]) takes
//!   only the writers' queue. The polls can run while it waits.
//! - Audit and sandbox polls and the lists of Requests (approvals, tasks,
//!   agents) release the hold after admission. Each local step borrows it
//!   again, including token renewal. Locking retires the session and
//!   cancels outstanding downloads.
//!
//! No `unsafe`: a `Condvar` wakes the writer.

use std::ops::Deref;
use std::sync::{
    Condvar, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    TryLockError,
};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A value the calls share; `None` once a writer took it out.
pub(crate) struct Hold<T> {
    value: RwLock<Option<T>>,
    /// Held by a waiting writer between its try and its wait, and by a
    /// read that lets go while it wakes the writer: the wake-up never falls
    /// between the two.
    released: Mutex<()>,
    idle: Condvar,
}

/// The shared hold. Dropping the inner read guard comes before the
/// wake-up, so the writer that wakes can take the write side.
pub(crate) struct Reading<'a, T> {
    guard: Option<RwLockReadGuard<'a, Option<T>>>,
    hold: &'a Hold<T>,
}

impl<T> Deref for Reading<'_, T> {
    type Target = Option<T>;

    fn deref(&self) -> &Option<T> {
        self.guard.as_ref().expect("read guard held")
    }
}

impl<T> Drop for Reading<'_, T> {
    fn drop(&mut self) {
        drop(self.guard.take());
        let _released = lock(&self.hold.released);
        self.hold.idle.notify_all();
    }
}

impl<T> Hold<T> {
    pub(crate) fn new(value: T) -> Self {
        Self {
            value: RwLock::new(Some(value)),
            released: Mutex::new(()),
            idle: Condvar::new(),
        }
    }

    /// The shared hold. Waits only while a writer holds the value, never
    /// for one waiting to.
    pub(crate) fn read(&self) -> Reading<'_, T> {
        Reading {
            guard: Some(self.value.read().unwrap_or_else(PoisonError::into_inner)),
            hold: self,
        }
    }

    /// The exclusive hold, once no read holds it. The caller is in the
    /// writers' queue ([`Queue::person`] or [`Queue::quiet`]): one writer
    /// waits here at a time.
    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, Option<T>> {
        let mut released = lock(&self.released);
        loop {
            match self.value.try_write() {
                Ok(guard) => return guard,
                Err(TryLockError::Poisoned(poisoned)) => return poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {}
            }
            released = self
                .idle
                .wait(released)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Takes the value out now, unless a call holds it.
    pub(crate) fn take_now(&self) -> Option<T> {
        match self.value.try_write() {
            Ok(mut guard) => guard.take(),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().take(),
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

/// Who goes first among the calls that change the account, and the
/// network reads behind them.
#[derive(Default)]
pub(crate) struct Queue {
    /// Every writer, one at a time.
    writers: Mutex<()>,
    /// The person's writes, while they wait and work.
    turn: Mutex<()>,
}

/// A person's write in the queue: the writers' place, then the polls'
/// turn, given back in that order.
pub(crate) struct PersonTurn<'a> {
    _writer: MutexGuard<'a, ()>,
    _turn: MutexGuard<'a, ()>,
}

impl Queue {
    /// A write the person asked for: the network reads that come after it
    /// wait for it.
    pub(crate) fn person(&self) -> PersonTurn<'_> {
        let turn = lock(&self.turn);
        PersonTurn {
            _writer: lock(&self.writers),
            _turn: turn,
        }
    }

    /// A sync applying what it fetched: after the other writers, and
    /// without holding up the network reads.
    pub(crate) fn quiet(&self) -> MutexGuard<'_, ()> {
        lock(&self.writers)
    }

    /// A network read: after the person's writes already waiting. Holds
    /// nothing once it returns.
    pub(crate) fn admit(&self) {
        drop(lock(&self.turn));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    /// Long enough for a call that does not wait to be done.
    const PROMPTLY: Duration = Duration::from_secs(2);
    /// Long enough to tell that a call waits.
    const A_WHILE: Duration = Duration::from_millis(150);

    /// Waits until another thread holds `m`: the call it makes has taken
    /// its place in the queue.
    fn taken(m: &Mutex<()>) {
        let deadline = std::time::Instant::now() + PROMPTLY;
        while m.try_lock().is_ok() {
            assert!(std::time::Instant::now() < deadline, "never queued");
            thread::yield_now();
        }
    }

    fn spawn(f: impl FnOnce() + Send + 'static) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            f();
            let _ = tx.send(());
        });
        rx
    }

    #[test]
    fn reads_do_not_wait_for_a_writer_waiting_for_a_read() {
        let (hold, queue) = (Arc::new(Hold::new(0)), Arc::new(Queue::default()));
        let stuck = hold.read();
        let writer = {
            let (hold, queue) = (Arc::clone(&hold), Arc::clone(&queue));
            spawn(move || {
                let _turn = queue.person();
                *hold.write() = Some(1);
            })
        };
        taken(&queue.writers);
        assert!(writer.recv_timeout(A_WHILE).is_err(), "the writer waits");
        let read = {
            let hold = Arc::clone(&hold);
            spawn(move || assert_eq!(*hold.read(), Some(0)))
        };
        read.recv_timeout(PROMPTLY)
            .expect("a read does not queue behind the writer");
        drop(stuck);
        writer.recv_timeout(PROMPTLY).expect("then the writer");
        assert_eq!(*hold.read(), Some(1));
    }

    #[test]
    fn polls_wait_for_a_decision_but_not_for_a_sync_applying() {
        let (hold, queue) = (Arc::new(Hold::new(0)), Arc::new(Queue::default()));
        // A network read stuck on a slow server: the device list.
        let stuck = hold.read();
        // A sync that fetched, waiting to apply.
        let apply = {
            let (hold, queue) = (Arc::clone(&hold), Arc::clone(&queue));
            spawn(move || {
                let _one = queue.quiet();
                *hold.write() = Some(1);
            })
        };
        taken(&queue.writers);
        assert!(apply.recv_timeout(A_WHILE).is_err(), "the sync waits");
        let poll = {
            let (hold, queue) = (Arc::clone(&hold), Arc::clone(&queue));
            spawn(move || {
                queue.admit();
                assert_eq!(*hold.read(), Some(0));
            })
        };
        poll.recv_timeout(PROMPTLY)
            .expect("a poll does not wait for a sync waiting to apply");

        // The person decides: the polls after that wait for the decision.
        let decision = {
            let (hold, queue) = (Arc::clone(&hold), Arc::clone(&queue));
            spawn(move || {
                let _turn = queue.person();
                let mut value = hold.write();
                assert_eq!(*value, Some(1), "after the sync");
                *value = Some(2);
            })
        };
        taken(&queue.turn);
        assert!(decision.recv_timeout(A_WHILE).is_err());
        let later = {
            let (hold, queue) = (Arc::clone(&hold), Arc::clone(&queue));
            spawn(move || {
                queue.admit();
                assert_eq!(*hold.read(), Some(2), "after the decision");
            })
        };
        assert!(
            later.recv_timeout(A_WHILE).is_err(),
            "a poll waits for the person's decision"
        );

        drop(stuck);
        apply.recv_timeout(PROMPTLY).expect("the sync applies");
        decision.recv_timeout(PROMPTLY).expect("then the decision");
        later.recv_timeout(PROMPTLY).expect("then the poll");
    }

    #[test]
    fn take_now_leaves_a_value_in_use() {
        let hold = Hold::new(7);
        let reading = hold.read();
        assert_eq!(hold.take_now(), None);
        drop(reading);
        assert_eq!(hold.take_now(), Some(7));
        assert_eq!(*hold.read(), None);
    }
}
