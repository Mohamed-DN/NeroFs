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
//! for ever because of what others do not read, neither at another address nor behind the same one. A
//! call that runs for long is left out of this until it has its reply, because its disk may hang.
//!
//! What waits is therefore at most the limit, plus what ran when it was reached and what runs for long,
//! which the permits bound ([`crate::export::TOTAL_PERMITS`]), plus one reply for each connection. Small
//! replies are counted but never wait. The calls of a connection that wait here go on in no order.
//!
//! Requests have a second one of these, by the same rules: a large record is not handed to its program
//! while too much is held, and nothing more is read from its connection meanwhile ([`crate::conn`]).

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::Notify;

/// Bytes of replies that may wait in the whole process before calls that return data do. Fewer on a small
/// machine ([`Waiting::for_memory`]).
pub const ALL_WAITING: usize = 256 * 1024 * 1024;
/// The same for one client address.
pub const CLIENT_WAITING: usize = ALL_WAITING / CLIENT_PART;
/// One client address has this part of the whole.
const CLIENT_PART: usize = 4;
/// Replies, and requests, each have this part of the memory at most.
const MEMORY_PART: u64 = 8;
/// Never less than this for all, so that every client goes on with several calls of 1 MiB at once.
const LEAST_WAITING: usize = 16 * 1024 * 1024;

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

/// The replies, or the requests, of a process; one for all its listeners.
#[derive(Debug)]
pub struct Waiting {
    client_limit: usize,
    all: Pile,
    clients: Mutex<HashMap<IpAddr, Weak<Pile>>>,
}

impl Waiting {
    /// Limits in bytes for all and for one client address.
    #[must_use]
    pub fn new(limit: usize, client_limit: usize) -> Self {
        Self {
            client_limit,
            all: Pile::new(limit),
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// The limits for a process that may use `memory` bytes: an eighth of it for all, between 16 MiB and
    /// [`ALL_WAITING`], which 2 GiB reach.
    #[must_use]
    pub fn for_memory(memory: u64) -> Self {
        let part = usize::try_from(memory / MEMORY_PART).unwrap_or(usize::MAX);
        let limit = part.clamp(LEAST_WAITING, ALL_WAITING);
        Self::new(limit, limit / CLIENT_PART)
    }

    /// Bytes that wait now.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.all.now.load(Ordering::SeqCst)
    }

    /// The part of one more connection of the client at `ip`. A call runs for long after `long`.
    pub(crate) fn of_connection(self: &Arc<Self>, ip: IpAddr, long: Duration) -> Arc<ConnWaiting> {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let client = clients.get(&ip).and_then(Weak::upgrade);
        let client = client.unwrap_or_else(|| {
            // Whoever has no connection any more is forgotten when somebody new comes.
            clients.retain(|_, c| c.strong_count() > 0);
            let new = Arc::new(Pile::new(self.client_limit));
            clients.insert(ip, Arc::downgrade(&new));
            new
        });
        Arc::new(ConnWaiting {
            replies: Arc::clone(self),
            client,
            data_calls: Pile::new(1),
            long,
        })
    }
}

impl Default for Waiting {
    fn default() -> Self {
        Self::new(ALL_WAITING, CLIENT_WAITING)
    }
}

/// The replies of one connection.
#[derive(Debug)]
pub(crate) struct ConnWaiting {
    replies: Arc<Waiting>,
    /// Shared by the connections of one address.
    client: Arc<Pile>,
    /// Calls that return data and run, but not for long, or whose reply waits; or large requests that do
    /// not run for long. One is always allowed.
    data_calls: Pile,
    long: Duration,
}

impl ConnWaiting {
    /// Whether a call that returns data may start.
    pub(crate) fn have_room(&self) -> bool {
        self.data_calls.has_room() || self.limits_have_room()
    }

    fn limits_have_room(&self) -> bool {
        self.client.has_room() && self.replies.all.has_room()
    }

    /// Waits until a large request may be handed to its program, and counts `bytes` for it.
    pub(crate) async fn request(self: &Arc<Self>, bytes: usize) -> Held {
        loop {
            let call = self.data_call();
            if call.start() {
                return call.end(bytes);
            }
            self.room().await;
        }
    }

    /// A call that returns data, not yet started.
    pub(crate) fn data_call(self: &Arc<Self>) -> Arc<DataCall> {
        Arc::new(DataCall {
            conn: Arc::clone(self),
            state: Mutex::new(CallState::default()),
        })
    }

    /// For a reply that never waits.
    pub(crate) fn small(self: &Arc<Self>) -> Held {
        Held {
            conn: Arc::clone(self),
            bytes: 0,
            call: None,
        }
    }

    /// Waits until a call that returns data may start. The connection's own calls are enough for that: each
    /// ends or runs for long, and its reply is written, or ends the connection, within a deadline.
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

#[derive(Debug, Default)]
struct CallState {
    /// Among [`ConnWaiting::data_calls`].
    counts: bool,
    runs_long: bool,
    has_reply: bool,
}

/// A call that returns data, from its start until its reply is written.
#[derive(Debug)]
pub(crate) struct DataCall {
    conn: Arc<ConnWaiting>,
    state: Mutex<CallState>,
}

impl DataCall {
    /// Whether it may start. Then it counts for its connection.
    pub(crate) fn start(&self) -> bool {
        let is_only_one = self.count(|_| true);
        let may = is_only_one || self.conn.limits_have_room();
        if !may {
            // This wakes whoever saw it here in the meantime.
            self.count(|_| false);
        }
        may
    }

    /// Waits for `run`, which starts and ends this call.
    pub(crate) async fn watch<F: Future>(&self, run: F) -> F::Output {
        let mut run = std::pin::pin!(run);
        if let Ok(out) = tokio::time::timeout(self.conn.long, &mut run).await {
            return out;
        }
        self.count(|state| {
            state.runs_long = !state.has_reply;
            state.has_reply
        });
        run.await
    }

    /// It has a reply with `bytes` of data.
    pub(crate) fn end(self: Arc<Self>, bytes: usize) -> Held {
        self.count(|state| {
            state.has_reply = true;
            state.runs_long = false;
            true
        });
        let mut held = self.conn.small();
        held.count(bytes);
        held.call = Some(self);
        held
    }

    /// Makes it count or not, as `f` says. Whether it is the only one that counts.
    fn count(&self, f: impl FnOnce(&mut CallState) -> bool) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let counts = f(&mut state) && !state.runs_long;
        let calls = &self.conn.data_calls;
        match (state.counts, counts) {
            (false, true) => {
                state.counts = true;
                return calls.add(1);
            }
            (true, false) => calls.remove(1),
            _ => {}
        }
        state.counts = counts;
        false
    }
}

impl Drop for DataCall {
    fn drop(&mut self) {
        self.count(|_| false);
    }
}

/// A reply, which counts until this is dropped.
#[derive(Debug)]
pub struct Held {
    conn: Arc<ConnWaiting>,
    bytes: usize,
    /// Dropped with the reply, or before by [`Self::let_next`].
    call: Option<Arc<DataCall>>,
}

impl Held {
    /// Its connection may start another one. The bytes still count.
    pub(crate) fn let_next(&mut self) {
        self.call = None;
    }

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

    const LONG: Duration = Duration::from_millis(100);

    fn start(conn: &Arc<ConnWaiting>) -> Option<Arc<DataCall>> {
        let call = conn.data_call();
        call.start().then_some(call)
    }

    /// A reply with data that waits.
    fn data(conn: &Arc<ConnWaiting>, bytes: usize) -> Held {
        start(conn).expect("it may start").end(bytes)
    }

    #[test]
    fn a_small_machine_has_smaller_limits() {
        const MIB: u64 = 1024 * 1024;
        for (memory, all, client) in [
            (64 * 1024 * MIB, 256, 64),
            (2048 * MIB, 256, 64),
            (1024 * MIB, 128, 32),
            (512 * MIB, 64, 16),
            (0, 16, 4),
        ] {
            let w = Waiting::for_memory(memory);
            assert_eq!((w.all.limit, w.client_limit), (all << 20, client << 20));
        }
    }

    #[test]
    fn an_address_has_a_limit_and_so_have_all_together() {
        let r = Arc::new(Waiting::new(100, 40));
        let (one, same) = (r.of_connection(ip(1), LONG), r.of_connection(ip(1), LONG));
        let _first = data(&one, 20);
        let second = data(&same, 20);
        assert!(!one.have_room(), "two connections, one limit");
        assert!(start(&one).is_none());
        drop(second);
        assert!(one.have_room());

        let other = r.of_connection(ip(2), LONG);
        let _much = data(&other, 39);
        let last = data(&r.of_connection(ip(3), LONG), 41);
        assert_eq!(r.bytes(), 100);
        assert!(!one.have_room() && start(&one).is_none());
        assert!(!other.have_room());
        drop(last);
        assert!(one.have_room() && other.have_room());
        // Only addresses that are still here are remembered.
        drop((other, _much));
        let _new = r.of_connection(ip(4), LONG);
        assert_eq!(r.clients.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_connection_may_always_have_one_and_never_a_second() {
        let r = Arc::new(Waiting::new(10, 10));
        let _full = data(&r.of_connection(ip(1), LONG), 1000);
        for from in [1, 2] {
            let conn = r.of_connection(ip(from), LONG);
            let mut small = conn.small();
            small.count(5);
            assert!(conn.have_room(), "a small reply is no data");
            // It counts from the start, not only when its reply is there.
            let running = start(&conn).unwrap();
            assert!(!conn.have_room());
            assert!(start(&conn).is_none());
            drop(running);
            assert!(start(&conn).is_some());
        }
        assert_eq!(r.bytes(), 1000);
    }

    #[test]
    fn a_reply_that_changes_its_size_is_counted_once() {
        let r = Arc::new(Waiting::new(100, 100));
        let mut held = data(&r.of_connection(ip(1), LONG), 60);
        held.count(70);
        assert_eq!(r.bytes(), 70);
        drop(held);
        assert_eq!(r.bytes(), 0);
    }

    /// Its disk may hang, and those of the others do not.
    #[tokio::test]
    async fn a_call_that_runs_for_long_keeps_no_place() {
        let r = Arc::new(Waiting::new(10, 10));
        let _full = data(&r.of_connection(ip(1), LONG), 1000);
        let conn = r.of_connection(ip(2), LONG);
        let call = start(&conn).unwrap();
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let same = Arc::clone(&call);
        let running = tokio::spawn(async move { same.watch(ended).await });
        assert!(!conn.have_room());
        let room = tokio::time::timeout(Duration::from_secs(5), conn.room());
        room.await.unwrap();
        end.send(()).unwrap();
        running.await.unwrap().unwrap();
        // Its reply counts again, once.
        let held = call.end(5);
        assert!(!conn.have_room());
        drop(held);
        assert!(conn.have_room());
        assert_eq!(conn.data_calls.now.load(Ordering::SeqCst), 0);
    }

    /// Each of the three limits on its own wakes whoever waits.
    #[tokio::test]
    async fn whoever_waits_goes_on_when_any_limit_allows_it() {
        for case in ["own", "client", "all"] {
            let r = Arc::new(Waiting::new(100, 40));
            let conn = r.of_connection(ip(1), LONG);
            let own = data(&conn, 1);
            let of_client = data(
                &r.of_connection(ip(1), LONG),
                if case == "all" { 1 } else { 60 },
            );
            let of_others = data(
                &r.of_connection(ip(2), LONG),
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
