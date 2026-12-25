// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! One bound for the memory of all requests and replies of the process (TM-MP-02).
//!
//! The limit of requests in flight is per connection, so without this the memory grows with the number
//! of connections: 256 of them, each with 16 replies of 1 MiB that nobody reads, are 4 GiB. A request
//! is counted before it runs, with its own size and the largest reply that it can have, and goes on
//! being counted until its reply is written. What does not fit waits and is not refused: the client
//! feels it as TCP back-pressure.
//!
//! One client address holds at most a share, so that a client that asks and does not read cannot stop
//! the others.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Bytes of requests and replies that all connections of a process hold together. A fixed constant
/// until a configuration key reads it.
pub const REQUEST_BUDGET: usize = 256 * 1024 * 1024;
/// Bytes of it that one client address holds. As many requests of 1 MiB as one dataset runs at once
/// ([`crate::export::DATASET_PERMITS`]), so more would only wait in another place.
pub const CLIENT_SHARE: usize = 64 * 1024 * 1024;

/// The budget; one per process, shared by every listener.
#[derive(Debug)]
pub struct RequestBudget {
    all: Arc<Semaphore>,
    share: usize,
    clients: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}

impl RequestBudget {
    /// A budget of `bytes`, of which one client address holds at most `share`.
    #[must_use]
    pub fn new(bytes: usize, share: usize) -> Self {
        let bytes = bytes.clamp(1, u32::MAX as usize);
        Self {
            all: Arc::new(Semaphore::new(bytes)),
            share: share.clamp(1, bytes),
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Bytes that nobody holds now.
    #[must_use]
    pub fn available(&self) -> usize {
        self.all.available_permits()
    }

    /// The part of the client at `ip`, the same for all its connections.
    pub(crate) fn client(&self, ip: IpAddr) -> ClientBudget {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let own = clients.get(&ip).and_then(Weak::upgrade).unwrap_or_else(|| {
            // Whoever has no connection any more is forgotten when somebody new comes.
            clients.retain(|_, c| c.strong_count() > 0);
            let new = Arc::new(Semaphore::new(self.share));
            clients.insert(ip, Arc::downgrade(&new));
            new
        });
        ClientBudget {
            all: Arc::clone(&self.all),
            own,
            share: self.share,
        }
    }
}

impl Default for RequestBudget {
    fn default() -> Self {
        Self::new(REQUEST_BUDGET, CLIENT_SHARE)
    }
}

/// What the connections of one client take from.
#[derive(Debug, Clone)]
pub(crate) struct ClientBudget {
    all: Arc<Semaphore>,
    own: Arc<Semaphore>,
    share: usize,
}

impl ClientBudget {
    /// Waits until `bytes` fit; a request larger than the share takes the whole share. `None` never
    /// happens while the budget exists (nothing closes it).
    pub(crate) async fn take(&self, bytes: usize) -> Option<Charge> {
        let n = u32::try_from(bytes.min(self.share)).ok()?;
        // The own share first: whoever used it up waits here and not in the queue of all.
        let own = Arc::clone(&self.own).acquire_many_owned(n).await.ok()?;
        let all = Arc::clone(&self.all).acquire_many_owned(n).await.ok()?;
        Some(Charge { own, all })
    }
}

/// Bytes held until this is dropped.
#[derive(Debug)]
pub(crate) struct Charge {
    own: OwnedSemaphorePermit,
    all: OwnedSemaphorePermit,
}

impl Charge {
    /// Gives back what is over `bytes`: the size of a reply is known only once it is there.
    pub(crate) fn shrink_to(&mut self, bytes: usize) {
        for part in [&mut self.own, &mut self.all] {
            drop(part.split(part.num_permits().saturating_sub(bytes)));
        }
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

    async fn waits(c: &ClientBudget, bytes: usize) -> bool {
        tokio::time::timeout(Duration::from_millis(50), c.take(bytes))
            .await
            .is_err()
    }

    #[tokio::test]
    async fn one_client_holds_its_share_and_no_more() {
        let b = RequestBudget::new(100, 40);
        let (one, same, other) = (b.client(ip(1)), b.client(ip(1)), b.client(ip(2)));
        let mut held = one.take(30).await.unwrap();
        assert!(waits(&same, 11).await, "two connections, one share");
        assert_eq!(b.available(), 70, "who gave up holds nothing");
        let _more = same.take(10).await.unwrap();
        // Larger than a share: it runs alone, and is not stuck for ever.
        let all = other.take(1000).await.unwrap();
        assert_eq!(b.available(), 20);
        held.shrink_to(5);
        held.shrink_to(50);
        assert_eq!(b.available(), 45);
        drop((held, all));
        assert_eq!(b.available(), 90);
    }

    #[tokio::test]
    async fn all_together_stay_inside_and_clients_that_left_are_forgotten() {
        let b = RequestBudget::new(100, 40);
        let mut held = Vec::new();
        for last in 1..=2 {
            held.push(b.client(ip(last)).take(40).await.unwrap());
        }
        let third = b.client(ip(3));
        assert!(waits(&third, 21).await);
        // The connection is gone but its bytes are still held: the share goes on being counted.
        assert!(waits(&b.client(ip(1)), 1).await);
        held.clear();
        assert!(third.take(40).await.is_some());
        drop(third);
        let _new = b.client(ip(4));
        assert_eq!(b.clients.lock().unwrap().len(), 1);
    }
}
