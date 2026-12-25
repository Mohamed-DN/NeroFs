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
//! the calls to the others.
//!
//! A connection with no such call that runs or whose reply waits may always start one. So nobody waits
//! for ever because of what others do not read, neither at another address nor behind the same one.
//!
//! What waits is therefore at most the limit, plus what ran when it was reached, which the permits bound
//! ([`crate::export::TOTAL_PERMITS`]), plus one reply for each connection. Small replies are counted but
//! never wait.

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

/// A number, and who waits for it to fall below its limit.
#[derive(Debug)]
struct Pile {
    limit: usize,
    now: AtomicUsize,
    fell: Notify,
}

impl Pile {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            now: AtomicUsize::new(0),
            fell: Notify::new(),
        }
    }

    fn has_room(&self) -> bool {
        self.now.load(Ordering::SeqCst) < self.limit
    }

    /// Whether there was room before.
    fn add(&self, n: usize) -> bool {
        self.now.fetch_add(n, Ordering::SeqCst) < self.limit
    }

    fn remove(&self, n: usize) {
        let before = self.now.fetch_sub(n, Ordering::SeqCst);
        if before >= self.limit && before.saturating_sub(n) < self.limit {
            self.fell.notify_waiters();
        }
    }
}

/// The replies of a process; one for all its listeners.
#[derive(Debug)]
pub struct Replies {
    client_limit: usize,
    all: Pile,
    clients: Mutex<HashMap<IpAddr, Weak<Pile>>>,
}

impl Replies {
    /// Limits in bytes for all and for one client address.
    #[must_use]
    pub fn new(limit: usize, client_limit: usize) -> Self {
        Self {
            client_limit,
            all: Pile::new(limit),
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Bytes that wait now.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.all.now.load(Ordering::SeqCst)
    }

    /// The part of one more connection of the client at `ip`.
    pub(crate) fn of_connection(self: &Arc<Self>, ip: IpAddr) -> Arc<ConnReplies> {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let client = clients.get(&ip).and_then(Weak::upgrade);
        let client = client.unwrap_or_else(|| {
            // Whoever has no connection any more is forgotten when somebody new comes.
            clients.retain(|_, c| c.strong_count() > 0);
            let new = Arc::new(Pile::new(self.client_limit));
            clients.insert(ip, Arc::downgrade(&new));
            new
        });
        Arc::new(ConnReplies {
            replies: Arc::clone(self),
            client,
            data_calls: Pile::new(1),
        })
    }
}

impl Default for Replies {
    fn default() -> Self {
        Self::new(ALL_WAITING, CLIENT_WAITING)
    }
}

/// The replies of one connection.
#[derive(Debug)]
pub(crate) struct ConnReplies {
    replies: Arc<Replies>,
    /// Shared by the connections of one address.
    client: Arc<Pile>,
    /// Calls that return data and run, or whose reply waits. One is always allowed.
    data_calls: Pile,
}

impl ConnReplies {
    /// Whether a call that returns data may start.
    pub(crate) fn have_room(&self) -> bool {
        self.data_calls.has_room() || self.limits_have_room()
    }

    fn limits_have_room(&self) -> bool {
        self.client.has_room() && self.replies.all.has_room()
    }

    /// Starts a call that returns data, if it may; it lasts until the result is dropped.
    pub(crate) fn start(self: &Arc<Self>) -> Option<Held> {
        let is_only_one = self.data_calls.add(1);
        // Dropped if it may not start, which wakes whoever saw it here in the meantime.
        let held = Held {
            conn: Arc::clone(self),
            bytes: 0,
            is_data: true,
        };
        (is_only_one || self.limits_have_room()).then_some(held)
    }

    /// For a reply that never waits.
    pub(crate) fn small(self: &Arc<Self>) -> Held {
        Held {
            conn: Arc::clone(self),
            bytes: 0,
            is_data: false,
        }
    }

    /// Waits until a call that returns data may start. The connection's own replies are enough for that:
    /// each is written, or ends the connection, within a deadline.
    pub(crate) async fn room(&self) {
        loop {
            let mut calls = std::pin::pin!(self.data_calls.fell.notified());
            let mut client = std::pin::pin!(self.client.fell.notified());
            let mut all = std::pin::pin!(self.replies.all.fell.notified());
            // Registered before the look, so that nothing is missed between the two.
            calls.as_mut().enable();
            client.as_mut().enable();
            all.as_mut().enable();
            if self.have_room() {
                return;
            }
            tokio::select! {
                () = calls => {}
                () = client => {}
                () = all => {}
            }
        }
    }
}

/// A call or its reply, which counts until this is dropped.
#[derive(Debug)]
pub struct Held {
    conn: Arc<ConnReplies>,
    bytes: usize,
    is_data: bool,
}

impl Held {
    /// Counts `bytes` as waiting, in place of what was counted before.
    pub(crate) fn count(&mut self, bytes: usize) {
        let before = std::mem::replace(&mut self.bytes, bytes);
        for pile in [&*self.conn.client, &self.conn.replies.all] {
            pile.add(bytes);
            pile.remove(before);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.count(0);
        if self.is_data {
            self.conn.data_calls.remove(1);
        }
    }
}

/// The same one: a call has only one.
impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Held {}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    /// A reply with data that waits.
    fn data(conn: &Arc<ConnReplies>, bytes: usize) -> Held {
        let mut held = conn.start().expect("it may start");
        held.count(bytes);
        held
    }

    #[test]
    fn an_address_has_a_limit_and_so_have_all_together() {
        let r = Arc::new(Replies::new(100, 40));
        let (one, same) = (r.of_connection(ip(1)), r.of_connection(ip(1)));
        let _first = data(&one, 20);
        let second = data(&same, 20);
        assert!(!one.have_room(), "two connections, one limit");
        assert!(one.start().is_none());
        drop(second);
        assert!(one.have_room());

        let other = r.of_connection(ip(2));
        let _much = data(&other, 39);
        let last = data(&r.of_connection(ip(3)), 41);
        assert_eq!(r.waiting(), 100);
        assert!(!one.have_room() && one.start().is_none());
        assert!(!other.have_room());
        drop(last);
        assert!(one.have_room() && other.have_room());
        // Only addresses that are still here are remembered.
        drop((other, _much));
        let _new = r.of_connection(ip(4));
        assert_eq!(r.clients.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_connection_may_always_have_one_and_never_a_second() {
        let r = Arc::new(Replies::new(10, 10));
        let _full = data(&r.of_connection(ip(1)), 1000);
        for from in [1, 2] {
            let conn = r.of_connection(ip(from));
            let mut small = conn.small();
            small.count(5);
            assert!(conn.have_room(), "a small reply is no data");
            // It counts from the start, not only when its reply is there.
            let running = conn.start().unwrap();
            assert!(!conn.have_room());
            assert!(conn.start().is_none());
            drop(running);
            assert!(conn.start().is_some());
        }
        assert_eq!(r.waiting(), 1000);
    }

    #[test]
    fn a_reply_that_changes_its_size_is_counted_once() {
        let r = Arc::new(Replies::new(100, 100));
        let mut held = data(&r.of_connection(ip(1)), 60);
        held.count(70);
        assert_eq!(r.waiting(), 70);
        drop(held);
        assert_eq!(r.waiting(), 0);
    }

    /// Each of the three limits on its own wakes whoever waits.
    #[tokio::test]
    async fn whoever_waits_goes_on_when_any_limit_allows_it() {
        for case in ["own", "client", "all"] {
            let r = Arc::new(Replies::new(100, 40));
            let conn = r.of_connection(ip(1));
            let own = data(&conn, 1);
            let of_client = data(&r.of_connection(ip(1)), if case == "all" { 1 } else { 60 });
            let of_others = data(
                &r.of_connection(ip(2)),
                if case == "client" { 1 } else { 120 },
            );
            let waiting = tokio::spawn(async move { conn.room().await });
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(!waiting.is_finished(), "{case}");
            let _rest = match case {
                "own" => {
                    drop(own);
                    [of_client, of_others]
                }
                "client" => {
                    drop(of_client);
                    [own, of_others]
                }
                _ => {
                    drop(of_others);
                    [own, of_client]
                }
            };
            let done = tokio::time::timeout(Duration::from_secs(5), waiting).await;
            done.expect(case).unwrap();
        }
    }
}
