// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! One bound for the replies of the whole process that are ready and not yet written (TM-MP-02).
//!
//! The limit of requests in flight is per connection, so without this the memory grows with the number
//! of connections: 256 of them, each with 16 replies of 1 MiB that nobody reads, are 4 GiB.
//!
//! A call that returns data (READ, READDIR) does not start while too much is waiting. It looks twice:
//! before it waits for its dataset, and again once it has the permit of the dataset, because many can
//! wait there. Nothing is reserved for calls that wait or run: a disk that hangs would hold it, and stop
//! the calls to the others. So what waits can exceed the limits by what runs at that moment, which the
//! permits bound ([`crate::export::TOTAL_PERMITS`]).
//!
//! Small replies are counted but never wait, and an address with little of its own waiting goes on when
//! others have used up everything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::Notify;

/// Bytes of replies that may wait in the whole process before calls that return data do. A fixed
/// constant until a configuration key reads it.
pub const ALL_WAITING: usize = 256 * 1024 * 1024;
/// The same for one client address.
pub const CLIENT_WAITING: usize = 64 * 1024 * 1024;
/// With less than this waiting, an address does not have to care about the others.
pub const CLIENT_ALWAYS: usize = 1024 * 1024;

/// Bytes that wait, and who waits for them to become fewer.
#[derive(Debug, Default)]
struct Pile {
    bytes: AtomicUsize,
    fewer: Notify,
}

impl Pile {
    fn is_under(&self, limit: usize) -> bool {
        self.bytes.load(Ordering::SeqCst) < limit
    }

    fn remove(&self, bytes: usize, limits: &[usize]) {
        let before = self.bytes.fetch_sub(bytes, Ordering::SeqCst);
        let now = before.saturating_sub(bytes);
        if limits.iter().any(|l| before >= *l && now < *l) {
            self.fewer.notify_waiters();
        }
    }
}

/// The replies of a process; one for all its listeners.
#[derive(Debug)]
pub struct Replies {
    limit: usize,
    client_limit: usize,
    always: usize,
    all: Pile,
    clients: Mutex<HashMap<IpAddr, Weak<Pile>>>,
}

impl Replies {
    /// Limits for all, for one client address, and what an address always has.
    #[must_use]
    pub fn new(limit: usize, client_limit: usize, always: usize) -> Self {
        Self {
            limit: limit.max(1),
            client_limit: client_limit.max(1),
            always: always.max(1),
            all: Pile::default(),
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Bytes that wait now.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.all.bytes.load(Ordering::SeqCst)
    }

    /// The part of the client at `ip`, the same for all its connections.
    pub(crate) fn of_client(self: &Arc<Self>, ip: IpAddr) -> ClientReplies {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let own = clients.get(&ip).and_then(Weak::upgrade).unwrap_or_else(|| {
            // Whoever has no connection any more is forgotten when somebody new comes.
            clients.retain(|_, c| c.strong_count() > 0);
            let new = Arc::new(Pile::default());
            clients.insert(ip, Arc::downgrade(&new));
            new
        });
        ClientReplies {
            replies: Arc::clone(self),
            own,
        }
    }
}

impl Default for Replies {
    fn default() -> Self {
        Self::new(ALL_WAITING, CLIENT_WAITING, CLIENT_ALWAYS)
    }
}

/// What the connections of one client address share.
#[derive(Debug, Clone)]
pub(crate) struct ClientReplies {
    replies: Arc<Replies>,
    own: Arc<Pile>,
}

impl ClientReplies {
    /// Whether a call that returns data may start.
    pub(crate) fn have_room(&self) -> bool {
        let r = &self.replies;
        self.own.is_under(r.client_limit)
            && (r.all.is_under(r.limit) || self.own.is_under(r.always))
    }

    /// Waits until one may start. It ends at the latest when the replies that wait were written or their
    /// connections closed, and each has a deadline for that.
    pub(crate) async fn room(&self) {
        loop {
            let mut own = std::pin::pin!(self.own.fewer.notified());
            let mut all = std::pin::pin!(self.replies.all.fewer.notified());
            // Registered before the look, so that nothing is missed between the two.
            own.as_mut().enable();
            all.as_mut().enable();
            if self.have_room() {
                return;
            }
            tokio::select! {
                () = own => {}
                () = all => {}
            }
        }
    }

    /// Counts `bytes` until the result is dropped.
    pub(crate) fn hold(&self, bytes: usize) -> Held {
        self.own.bytes.fetch_add(bytes, Ordering::SeqCst);
        self.replies.all.bytes.fetch_add(bytes, Ordering::SeqCst);
        Held {
            client: self.clone(),
            bytes,
        }
    }
}

/// Bytes that count as waiting until this is dropped.
#[derive(Debug)]
pub(crate) struct Held {
    client: ClientReplies,
    bytes: usize,
}

impl Drop for Held {
    fn drop(&mut self) {
        let r = &self.client.replies;
        self.client
            .own
            .remove(self.bytes, &[r.client_limit, r.always]);
        r.all.remove(self.bytes, &[r.limit]);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    #[tokio::test]
    async fn an_address_waits_for_its_own_replies_and_little_ones_go_on() {
        let r = Arc::new(Replies::new(100, 40, 10));
        let (one, same, other) = (r.of_client(ip(1)), r.of_client(ip(1)), r.of_client(ip(2)));
        let first = one.hold(30);
        assert!(same.have_room());
        let second = one.hold(30);
        assert!(!same.have_room(), "two connections, one limit");
        assert!(other.have_room());
        let _more = r.of_client(ip(3)).hold(39);
        let little = other.hold(9);
        // All together are over the limit now.
        assert_eq!(r.waiting(), 108);
        assert!(!r.of_client(ip(3)).have_room());
        assert!(other.have_room(), "it has little of its own");
        drop((first, second, little));
        assert_eq!(r.waiting(), 39);
        assert!(same.have_room() && r.of_client(ip(3)).have_room());
    }

    #[tokio::test]
    async fn whoever_waits_goes_on_when_replies_are_written() {
        let r = Arc::new(Replies::new(100, 40, 10));
        for (mine, others) in [(40, 0), (20, 90)] {
            let (one, two) = (r.of_client(ip(1)), r.of_client(ip(2)));
            let held = (one.hold(mine), two.hold(others));
            let waiting = tokio::spawn(async move { one.room().await });
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(!waiting.is_finished(), "{mine} {others}");
            drop(held);
            let done = tokio::time::timeout(Duration::from_secs(5), waiting);
            done.await.unwrap().unwrap();
        }
        // Only addresses that are still here are remembered.
        let _new = r.of_client(ip(4));
        assert_eq!(r.clients.lock().unwrap().len(), 1);
    }
}
