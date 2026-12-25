// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The asynchronous connection driver (WP-MB2: R-MB2-6, R-MB2-9, R-MB2-10).
//!
//! One reader loop (records, bounded in-flight requests, back-pressure), one task per request,
//! one writer task with a deadline per reply. Generic over the stream, so tests use in-memory
//! pipes and the server hands it the accepted `ConnStream`.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::budget::{Charge, ClientBudget, RequestBudget};
use crate::export::{BUSY_WAIT, ConnContext};
use crate::program::{Handling, RpcService};
use crate::record::{RecordDecoder, RecordError};

/// Requests processed at once per connection (R-MB2-10).
pub const MAX_INFLIGHT: usize = 16;
/// A record that has started must complete within this time (R-MB2-6).
pub const RECORD_TIMEOUT: Duration = Duration::from_secs(30);
/// A reply must be written within this time (R-MB1-22, R-MB2-9).
pub const REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// An authenticated connection that sends nothing for this long is closed (R-MB2-9).
pub const POST_AUTH_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);
/// A request that runs longer than this gives its in-flight slot (and its bytes in the budget of all
/// requests) back and takes one again for its
/// reply, so that calls to a disk that hangs do not keep the calls to other datasets from being read.
/// Longer than [`BUSY_WAIT`], so what runs this long has started and holds permits of its dataset:
/// their number is bounded by the connection's share.
pub const SLOT_TIMEOUT: Duration = Duration::from_secs(10);
const _: () = assert!(SLOT_TIMEOUT.as_secs() > BUSY_WAIT.as_secs());
/// Bytes of records that all unauthenticated connections of a process may hold together
/// (R-MB2-27). A fixed constant until a configuration key reads it.
pub const PRE_AUTH_BUDGET: usize = 64 * 1024 * 1024;
/// Bytes read from the socket at a time.
const READ_CHUNK: usize = 64 * 1024;

/// The process-wide pre-authentication byte budget (R-MB2-27, TM-MP-02). Before a connection has
/// authenticated, every byte it reads is counted here until its record has been handled; a
/// connection whose next bytes do not fit stops reading (TCP back-pressure) and is closed when
/// that lasts longer than the record deadline. The cap is a filter, not a boundary: a peer that
/// authenticates is no longer counted.
#[derive(Debug)]
pub struct PreAuthBudget {
    permits: Semaphore,
    total: usize,
}

impl PreAuthBudget {
    /// A budget of `bytes`.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            permits: Semaphore::new(bytes),
            total: bytes,
        }
    }

    /// Bytes not held by any connection now.
    #[must_use]
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }

    /// The size of the budget.
    #[must_use]
    pub fn total(&self) -> usize {
        self.total
    }
}

impl Default for PreAuthBudget {
    fn default() -> Self {
        Self::new(PRE_AUTH_BUDGET)
    }
}

/// What one connection holds of the budget; everything goes back when the connection (and its
/// request tasks) are gone.
#[derive(Debug)]
struct Hold {
    budget: Arc<PreAuthBudget>,
    held: AtomicUsize,
}

impl Hold {
    fn new(budget: Arc<PreAuthBudget>) -> Self {
        Self {
            budget,
            held: AtomicUsize::new(0),
        }
    }

    /// Waits up to `wait` for `n` bytes of budget.
    async fn take(&self, n: usize, wait: Duration) -> bool {
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        match tokio::time::timeout(wait, self.budget.permits.acquire_many(n32)).await {
            Ok(Ok(permit)) => {
                permit.forget();
                self.held.fetch_add(n, Ordering::SeqCst);
                true
            }
            _ => false,
        }
    }

    /// Gives back at most `n` bytes.
    fn give(&self, n: usize) {
        let mut cur = self.held.load(Ordering::SeqCst);
        loop {
            let g = n.min(cur);
            if g == 0 {
                return;
            }
            match self.held.compare_exchange(
                cur,
                cur.saturating_sub(g),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    self.budget.permits.add_permits(g);
                    return;
                }
                Err(now) => cur = now,
            }
        }
    }

    fn give_all(&self) {
        let g = self.held.swap(0, Ordering::SeqCst);
        if g > 0 {
            self.budget.permits.add_permits(g);
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.give_all();
    }
}

/// Limits of one connection; the defaults are the constants above.
#[derive(Debug, Clone)]
pub struct ConnOptions {
    /// Requests processed at once.
    pub max_inflight: usize,
    /// Time after which a running request no longer counts as one of them ([`SLOT_TIMEOUT`]).
    pub slot_timeout: Duration,
    /// Time a started record has to complete.
    pub record_timeout: Duration,
    /// Time one reply has to be written completely.
    pub write_timeout: Duration,
    /// Silence tolerated on an authenticated connection.
    pub post_auth_idle: Duration,
    /// Bytes of unauthenticated records all connections sharing this budget may hold (R-MB2-27).
    pub pre_auth_budget: Arc<PreAuthBudget>,
    /// Bytes of requests and replies all connections sharing this budget may hold (TM-MP-02).
    pub request_budget: Arc<RequestBudget>,
}

impl Default for ConnOptions {
    fn default() -> Self {
        Self {
            max_inflight: MAX_INFLIGHT,
            slot_timeout: SLOT_TIMEOUT,
            record_timeout: RECORD_TIMEOUT,
            write_timeout: REPLY_WRITE_TIMEOUT,
            post_auth_idle: POST_AUTH_IDLE_TIMEOUT,
            pre_auth_budget: Arc::new(PreAuthBudget::default()),
            request_budget: Arc::new(RequestBudget::default()),
        }
    }
}

/// Why [`serve_connection`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    /// The peer closed its side; requests in flight were answered first.
    PeerClosed,
    /// The server is shutting down; requests in flight were answered first.
    Shutdown,
    /// The byte stream is not valid record marking.
    Record(RecordError),
    /// A started record did not complete in time.
    RecordTimeout,
    /// An authenticated connection stayed silent too long.
    IdleTimeout,
    /// A reply could not be written within the deadline (the peer is not reading).
    WriteTimeout,
    /// A write failed.
    WriteError,
    /// A read failed (including the pre-authentication idle timeout of the stream).
    ReadError(io::ErrorKind),
    /// The network no longer vouches for the peer.
    Withdrawn,
    /// A message that cannot be answered and leaves the stream suspect.
    Protocol,
    /// A request task failed (panicked).
    TaskFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteEnd {
    Done,
    Timeout,
    Error,
}

/// The place of a request among those of its connection, and its bytes in the budget of all.
struct Slot {
    _permit: OwnedSemaphorePermit,
    charge: Charge,
}

impl Slot {
    /// Waits for both. `None` if one of them is closed, which nothing does.
    async fn take(permits: Arc<Semaphore>, budget: &ClientBudget, bytes: usize) -> Option<Self> {
        let permit = permits.acquire_owned().await.ok()?;
        Some(Self {
            _permit: permit,
            charge: budget.take(bytes).await?,
        })
    }
}

/// A reply and the slot of its request: the slot is free again only when the reply is written, so a
/// peer that does not read holds at most `max_inflight` replies.
type QueuedReply = (Vec<u8>, Slot);

async fn write_loop<W>(
    mut out: W,
    mut replies: mpsc::Receiver<QueuedReply>,
    deadline: Duration,
) -> WriteEnd
where
    W: AsyncWrite + Unpin,
{
    while let Some((reply, _slot)) = replies.recv().await {
        // The whole reply, not "progress": a peer that reads a byte a second is closed too.
        let sent = tokio::time::timeout(deadline, async {
            out.write_all(&reply).await?;
            out.flush().await
        })
        .await;
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return WriteEnd::Error,
            Err(_) => return WriteEnd::Timeout,
        }
    }
    // Every sender is gone: everything was written. Close our side.
    let _ = tokio::time::timeout(deadline, out.shutdown()).await;
    WriteEnd::Done
}

fn write_reason(end: WriteEnd) -> CloseReason {
    match end {
        WriteEnd::Timeout => CloseReason::WriteTimeout,
        WriteEnd::Done | WriteEnd::Error => CloseReason::WriteError,
    }
}

async fn read_some<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    limit: Option<Duration>,
) -> Result<io::Result<usize>, tokio::time::error::Elapsed> {
    match limit {
        Some(d) => tokio::time::timeout(d, reader.read(buf)).await,
        None => Ok(reader.read(buf).await),
    }
}

/// Serves one connection until it ends. Replies to the requests in flight are written (within
/// the deadline) when the peer closes or `shutdown` completes; on every other reason the
/// connection is closed at once; the call then returns when the requests that still run have ended.
pub async fn serve_connection<S, F>(
    stream: S,
    ctx: Arc<ConnContext>,
    service: Arc<RpcService>,
    opts: ConnOptions,
    shutdown: F,
) -> CloseReason
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()> + Send,
{
    let inflight = opts.max_inflight.max(1);
    let (mut reader, out) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel::<QueuedReply>(inflight);
    let mut writer = tokio::spawn(write_loop(out, rx, opts.write_timeout));
    let mut writer_end: Option<WriteEnd> = None;
    let permits = Arc::new(Semaphore::new(inflight));
    let closing = Arc::new(Notify::new());
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut decoder = RecordDecoder::new();
    let mut chunk = vec![0u8; READ_CHUNK];
    let mut partial_since: Option<Instant> = None;
    let mut seen_records = 0u64;
    let budget = opts.request_budget.client(ctx.peer_ip());
    let hold = Arc::new(Hold::new(Arc::clone(&opts.pre_auth_budget)));
    tokio::pin!(shutdown);

    let reason = 'conn: loop {
        // Authenticated connections are no longer counted against the budget (R-MB2-27).
        if ctx.is_authenticated() {
            hold.give_all();
        }
        // A request task that failed ends the connection (TM-MP-01).
        while let Some(done) = tasks.try_join_next() {
            if done.is_err() {
                service.protocol_error(&ctx, "request task failed");
                break 'conn CloseReason::TaskFailed;
            }
        }

        // Every complete record waits for a slot before it runs: while all are taken, or the memory of
        // all requests is, nothing more is read, so the client feels TCP back-pressure and nothing is dropped.
        while let Some((record, used)) = decoder.next_record_with_wire_len() {
            let slot = tokio::select! {
                s = Slot::take(Arc::clone(&permits), &budget, service.weight(&record)) => match s {
                    Some(s) => s,
                    None => break 'conn CloseReason::TaskFailed,
                },
                () = &mut shutdown => break 'conn CloseReason::Shutdown,
                () = ctx.withdrawn() => break 'conn CloseReason::Withdrawn,
                () = closing.notified() => break 'conn CloseReason::Protocol,
                end = &mut writer => {
                    let end = end.unwrap_or(WriteEnd::Error);
                    writer_end = Some(end);
                    break 'conn write_reason(end);
                }
            };
            let (permits, slot_timeout) = (Arc::clone(&permits), opts.slot_timeout);
            let (tx, service, ctx, closing, hold, budget) = (
                tx.clone(),
                Arc::clone(&service),
                Arc::clone(&ctx),
                Arc::clone(&closing),
                Arc::clone(&hold),
                budget.clone(),
            );
            tasks.spawn(async move {
                let mut slot = Some(slot);
                let handling = {
                    let mut call = std::pin::pin!(service.handle_record(&ctx, &record));
                    if let Ok(h) = tokio::time::timeout(slot_timeout, &mut call).await {
                        h
                    } else {
                        // The call goes on: it may be changing something.
                        drop(slot.take());
                        call.await
                    }
                };
                // The request is done with its bytes: return the exact wire length (payload plus
                // every fragment header) so multi-fragment records cannot leak budget (M-1).
                drop(record);
                hold.give(used);
                match handling {
                    Handling::Reply(bytes) => {
                        let slot = match slot {
                            Some(mut s) => {
                                s.charge.shrink_to(bytes.len());
                                s
                            }
                            None => match Slot::take(permits, &budget, bytes.len()).await {
                                Some(s) => s,
                                None => return,
                            },
                        };
                        // A closed queue means the writer is gone; the connection is ending.
                        let _ = tx.send((bytes, slot)).await;
                    }
                    Handling::Drop => {}
                    Handling::Close => closing.notify_one(),
                }
            });
        }

        // Nothing buffered and nothing running: whatever framing bytes are still counted go back.
        if !decoder.has_partial_record() && tasks.is_empty() {
            hold.give_all();
        }

        // How long may the next read stay pending? A started record has a deadline; an
        // authenticated connection has an idle limit; an unauthenticated one is bounded by the
        // stream itself (R-MB1-11).
        let limit = if decoder.has_partial_record() {
            let since = *partial_since.get_or_insert_with(Instant::now);
            let used = since.elapsed();
            if used >= opts.record_timeout {
                break CloseReason::RecordTimeout;
            }
            Some((
                opts.record_timeout.saturating_sub(used),
                CloseReason::RecordTimeout,
            ))
        } else {
            partial_since = None;
            ctx.is_authenticated()
                .then_some((opts.post_auth_idle, CloseReason::IdleTimeout))
        };

        let read = tokio::select! {
            r = read_some(&mut reader, &mut chunk, limit.map(|(d, _)| d)) => r,
            () = &mut shutdown => break CloseReason::Shutdown,
            () = ctx.withdrawn() => break CloseReason::Withdrawn,
            () = closing.notified() => break CloseReason::Protocol,
            // A request just authenticated the connection: the idle limit now applies.
            () = ctx.authenticated(), if !ctx.is_authenticated() => continue,
            end = &mut writer => {
                let end = end.unwrap_or(WriteEnd::Error);
                writer_end = Some(end);
                break write_reason(end);
            }
        };
        match read {
            Err(_elapsed) => break limit.map_or(CloseReason::IdleTimeout, |(_, why)| why),
            Ok(Err(e)) => break CloseReason::ReadError(e.kind()),
            Ok(Ok(0)) => break CloseReason::PeerClosed,
            Ok(Ok(n)) => {
                let Some(bytes) = chunk.get(..n) else {
                    break CloseReason::Protocol;
                };
                // Before authentication the bytes count against the process-wide budget; when
                // they do not fit, nothing more is read from this peer (R-MB2-27).
                if !ctx.is_authenticated() {
                    let fits = tokio::select! {
                        ok = hold.take(n, opts.record_timeout) => ok,
                        () = &mut shutdown => break CloseReason::Shutdown,
                        () = ctx.withdrawn() => break CloseReason::Withdrawn,
                    };
                    if !fits {
                        service.protocol_error(&ctx, "pre-authentication budget exhausted");
                        break CloseReason::RecordTimeout;
                    }
                }
                if let Err(e) = decoder.push(bytes) {
                    service.protocol_error(&ctx, "bad record marking");
                    break CloseReason::Record(e);
                }
                // A record completed: the next one gets its own deadline (M-1, R-MB2-6).
                if decoder.completed_records() != seen_records {
                    seen_records = decoder.completed_records();
                    partial_since = None;
                }
            }
        }
    };

    let graceful = matches!(reason, CloseReason::PeerClosed | CloseReason::Shutdown);
    let mut reader = Some(reader);
    if !graceful {
        // Nobody reads the replies any more, but the requests are not cancelled: a VFS call that
        // started cannot be stopped, and its request must still record the reply for a client that
        // reconnects and retransmits (the duplicate request cache forgets a cancelled request).
        writer.abort();
        // With the reading half gone too the socket closes now, so the peer can reconnect while a
        // slow request still runs.
        drop(reader.take());
    }
    drop(tx);
    let answered = async {
        while tasks.join_next().await.is_some() {}
        match writer_end {
            Some(end) => end,
            None if graceful => (&mut writer).await.unwrap_or(WriteEnd::Error),
            None => WriteEnd::Done,
        }
    };
    // A peer that closed its side may take minutes to read its last answers: it loses them too when
    // the network stops vouching for it.
    let end = {
        let mut answered = std::pin::pin!(answered);
        tokio::select! {
            end = &mut answered => Some(end),
            () = ctx.withdrawn(), if graceful => None,
        }
    };
    let Some(end) = end else {
        writer.abort();
        drop(reader.take());
        while tasks.join_next().await.is_some() {}
        return CloseReason::Withdrawn;
    };
    if graceful && end != WriteEnd::Done {
        return write_reason(end);
    }
    reason
}
