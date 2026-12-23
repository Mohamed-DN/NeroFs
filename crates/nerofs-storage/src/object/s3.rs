// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Feature-gated S3-compatible [`RemoteStore`] backed by `object_store` on one private tokio
//! runtime thread (`Q2-21`, `WP-2.2a`, `TM-CX-02`, `TM-CR-05`, `TM-CR-08`).
//!
//! Uses `rustls` + `aws-lc-rs` (no OpenSSL) and exposes **no** TLS certificate-verification bypass
//! flag (`TM-CR-08`).

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::Duration;

use async_trait::async_trait;
use http_body::{Body, Frame};
use nerofs_core::{Error, ErrorKind, Result};
use object_store::aws::AmazonS3Builder;
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse,
    HttpResponseBody, HttpService, ReqwestConnector,
};
use object_store::path::Path as ObjectPath;
use object_store::{
    Certificate, ClientOptions, ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload,
    RetryConfig,
};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::UnboundedSender;

use super::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteHealth, RemoteStore, S3Config,
};

const MAX_IN_FLIGHT_REQUESTS: usize = 64;

enum Cmd {
    Put {
        key: String,
        body: Vec<u8>,
        opts: PutOpts,
        reply: mpsc::SyncSender<Result<PutReceipt>>,
    },
    GetRange {
        key: String,
        start: u64,
        len: usize,
        reply: mpsc::SyncSender<Result<Vec<u8>>>,
    },
    Get {
        key: String,
        reply: mpsc::SyncSender<Result<Vec<u8>>>,
    },
    Head {
        key: String,
        reply: mpsc::SyncSender<Result<ObjectMeta>>,
    },
    Delete {
        key: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    List {
        prefix: String,
        after: Option<String>,
        limit: usize,
        reply: mpsc::SyncSender<Result<Vec<ObjectMeta>>>,
    },
}

/// Completion handle returned by async-bridged operations on [`S3RemoteStore`].
#[derive(Debug)]
pub struct RemoteHandle<T> {
    rx: mpsc::Receiver<Result<T>>,
}

impl<T> RemoteHandle<T> {
    /// Waits for the private runtime thread to finish the request.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] if the worker thread terminated unexpectedly, else the request error.
    pub fn wait(self) -> Result<T> {
        self.rx
            .recv()
            .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 worker thread closed"))?
    }
}

/// The reason chain of `err`, itself first.
fn chain<'a>(
    err: &'a object_store::Error,
) -> impl Iterator<Item = &'a (dyn std::error::Error + 'static)> {
    std::iter::successors(Some(err as &(dyn std::error::Error + 'static)), |e| {
        e.source()
    })
}

fn map_os_err(op: &str, err: &object_store::Error) -> Error {
    if let Some((kind, why)) = answered(err) {
        return Error::new(kind, format!("S3 {op}: {why}"));
    }
    let (kind, why) = match err {
        object_store::Error::NotFound { .. } => (ErrorKind::NotFound, "object not found"),
        object_store::Error::AlreadyExists { .. } | object_store::Error::Precondition { .. } => {
            (ErrorKind::AlreadyExists, "already exists")
        }
        object_store::Error::PermissionDenied { .. }
        | object_store::Error::Unauthenticated { .. } => {
            (ErrorKind::PermissionDenied, "access denied")
        }
        object_store::Error::InvalidPath { .. } => (ErrorKind::InvalidArgument, "invalid path"),
        object_store::Error::NotSupported { .. } => {
            (ErrorKind::Unsupported, "operation unsupported")
        }
        _ => unanswered(err),
    };
    Error::new(kind, format!("S3 {op}: {why}"))
}

/// S3 error codes whose meaning does not depend on the HTTP status.
const CODES: [(&str, ErrorKind, &str); 10] = {
    const DENIED: ErrorKind = ErrorKind::PermissionDenied;
    const REFUSED: &str = "credentials refused";
    [
        ("ExpiredToken", DENIED, REFUSED),
        ("InvalidToken", DENIED, REFUSED),
        ("TokenRefreshRequired", DENIED, REFUSED),
        ("InvalidAccessKeyId", DENIED, REFUSED),
        ("SignatureDoesNotMatch", DENIED, REFUSED),
        ("AuthorizationHeaderMalformed", DENIED, REFUSED),
        (
            "RequestTimeTooSkewed",
            DENIED,
            "the clock of this server is wrong",
        ),
        ("NoSuchBucket", DENIED, "the bucket does not exist"),
        ("RequestTimeout", ErrorKind::Unavailable, "timed out"),
        ("SlowDown", ErrorKind::Unavailable, "the store is busy"),
    ]
};

/// Kind and description of what the store answered, if that says more than the variant of `err`. The
/// text of the server is not repeated: it is data of the other side.
fn answered(err: &object_store::Error) -> Option<(ErrorKind, String)> {
    let answer = chain(err).find_map(|e| e.downcast_ref::<object_store::RetryError>())?;
    let status = answer.status()?.as_u16();
    let body = answer.body().unwrap_or_default();
    let known = CODES
        .iter()
        .find(|(code, ..)| body.contains(&format!("<Code>{code}</Code>")));
    if let Some((code, kind, why)) = known {
        return Some((*kind, format!("{why} ({code})")));
    }
    match status {
        // These have a variant of their own.
        304 | 401 | 403 | 404 | 409 | 412 => None,
        // 200: a server may answer so and report an error in the body.
        200 | 408 | 429 | 500..=599 => Some((
            ErrorKind::Unavailable,
            format!("transient backend error (HTTP {status})"),
        )),
        300..=399 => Some((ErrorKind::Io, REDIRECTED.to_owned())),
        _ => Some((ErrorKind::Io, format!("backend error (HTTP {status})"))),
    }
}

const REDIRECTED: &str =
    "the store sends the request elsewhere (check the endpoint, the region and path_style)";

/// Kind and description of an error without an answer that can be used.
fn unanswered(err: &object_store::Error) -> (ErrorKind, &'static str) {
    if chain(err).any(|e| e.is::<TooLong>()) {
        return (
            ErrorKind::Corrupt,
            "the store sent more bytes than expected",
        );
    }
    // Only what is below the request: the text of the request itself has the names of host and bucket.
    let request = chain(err).find(|e| e.is::<object_store::RetryError>());
    let transport = chain(err).find(|e| e.is::<HttpError>());
    let Some(first) = request.and_then(std::error::Error::source).or(transport) else {
        return (ErrorKind::Io, "backend error");
    };
    let below = std::iter::successors(Some(first), |e| e.source());
    let text: Vec<_> = below.map(|e| e.to_string().to_ascii_lowercase()).collect();
    if text.iter().any(|t| t.contains("certificate")) {
        // Waiting does not help, so this must not look like a store that is down.
        return (
            ErrorKind::PermissionDenied,
            "the certificate of the store is not accepted (check the endpoint and ca_file)",
        );
    }
    if text.iter().any(|t| t.contains("redirect without location")) {
        return (ErrorKind::Io, REDIRECTED);
    }
    (ErrorKind::Unavailable, "the store does not answer")
}

/// Most bytes of the answer to an upload or a deletion, and of an error.
const MAX_ANSWER: u64 = 1 << 20;
/// Most bytes of a page of a listing: 1000 keys.
const MAX_LISTING: u64 = 16 << 20;
/// Most bytes of an object that is read whole.
const MAX_OBJECT: u64 = 1 << 30;

/// An answer was longer than what was asked for.
#[derive(Debug)]
struct TooLong;

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the answer is too long")
    }
}

impl std::error::Error for TooLong {}

/// Builds the usual HTTP client, but with a limit on every answer. The length of an answer is up to the
/// store, and must not decide how much memory this server uses. `object_store` collects errors and
/// listings itself and first allocates what `Content-Length` says; if that fails, the process ends.
#[derive(Debug)]
struct CappedConnector;

impl HttpConnector for CappedConnector {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let inner = ReqwestConnector::default().connect(options)?;
        Ok(HttpClient::new(CappedService(inner)))
    }
}

#[derive(Debug)]
struct CappedService(HttpClient);

#[async_trait]
impl HttpService for CappedService {
    async fn call(&self, req: HttpRequest) -> std::result::Result<HttpResponse, HttpError> {
        let expected = expected_len(&req);
        let (parts, body) = self.0.execute(req).await?.into_parts();
        let left = if parts.status.is_success() {
            expected
        } else {
            MAX_ANSWER
        };
        let body = HttpResponseBody::new(CappedBody { body, left });
        Ok(HttpResponse::from_parts(parts, body))
    }
}

/// Most bytes that a successful answer to `req` can have.
fn expected_len(req: &HttpRequest) -> u64 {
    if req.method().as_str() != "GET" {
        return MAX_ANSWER;
    }
    if req.uri().query().is_some_and(|q| q.contains("list-type=")) {
        return MAX_LISTING;
    }
    let range = req.headers().get("range").and_then(|v| v.to_str().ok());
    let range = range
        .and_then(|v| v.strip_prefix("bytes="))
        .and_then(|v| v.split_once('-'))
        .and_then(|(from, to)| Some((from.parse::<u64>().ok()?, to.parse::<u64>().ok()?)));
    range.map_or(MAX_OBJECT, |(from, to)| {
        to.saturating_sub(from).saturating_add(1)
    })
}

/// A body that ends with an error after `left` bytes. It has no size hint, so nobody allocates for bytes that
/// did not come.
struct CappedBody {
    body: HttpResponseBody,
    left: u64,
}

impl Body for CappedBody {
    type Data = <HttpResponseBody as Body>::Data;
    type Error = HttpError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, HttpError>>> {
        let frame = std::task::ready!(Pin::new(&mut self.body).poll_frame(cx));
        if let Some(Ok(frame)) = &frame {
            let len = frame.data_ref().map_or(0, |d| d.len() as u64);
            let Some(left) = self.left.checked_sub(len) else {
                return Poll::Ready(Some(Err(HttpError::new(HttpErrorKind::Decode, TooLong))));
            };
            self.left = left;
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

fn join_prefix(prefix: &str, key: &str) -> Result<ObjectPath> {
    let clean_p = prefix.trim_matches('/');
    let clean_k = key.trim_start_matches('/');
    let full = if clean_p.is_empty() {
        clean_k.to_owned()
    } else if clean_k.is_empty() {
        clean_p.to_owned()
    } else {
        format!("{clean_p}/{clean_k}")
    };
    ObjectPath::parse(&full)
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "invalid S3 object key"))
}

fn strip_prefix(prefix: &str, full: &str) -> String {
    let clean_p = prefix.trim_matches('/');
    if clean_p.is_empty() {
        full.to_owned()
    } else {
        full.strip_prefix(clean_p)
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(full)
            .to_owned()
    }
}

/// Production S3-compatible [`RemoteStore`] owning one private single-threaded tokio runtime.
pub struct S3RemoteStore {
    tx: Mutex<Option<UnboundedSender<Cmd>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    healthy: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
}

impl std::fmt::Debug for S3RemoteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3RemoteStore")
            .field("health", &self.health())
            .finish_non_exhaustive()
    }
}

impl S3RemoteStore {
    /// Connects to an S3-compatible endpoint after validating TLS and secret invariants (`TM-CX-02`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidConfig`] on invalid config or TLS policy violation; [`ErrorKind::Io`]
    /// if the client builder or private runtime thread fails to start.
    pub fn open(config: &S3Config) -> Result<Self> {
        config.validate()?;
        let mut client_opts = ClientOptions::new()
            .with_timeout(config.request_timeout)
            .with_connect_timeout(config.request_timeout.min(Duration::from_secs(10)))
            .with_allow_http(config.allow_insecure_http_lab);
        if let Some(pem) = &config.ca_pem {
            let bad = || Error::new(ErrorKind::InvalidConfig, "S3 CA file is not a PEM bundle");
            let certs = Certificate::from_pem_bundle(pem).map_err(|_| bad())?;
            if certs.is_empty() {
                return Err(bad());
            }
            // These and no others: a CA that the system trusts must not vouch for this store.
            client_opts = client_opts.with_no_system_certificates(true);
            for c in certs {
                client_opts = client_opts.with_root_certificate(c);
            }
        }
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(&config.bucket)
            .with_region(&config.region)
            .with_endpoint(&config.endpoint)
            .with_access_key_id(config.access_key_id.expose_secret())
            .with_secret_access_key(config.secret_access_key.expose_secret())
            .with_allow_http(config.allow_insecure_http_lab)
            .with_virtual_hosted_style_request(!config.force_path_style)
            .with_client_options(client_opts)
            .with_http_connector(CappedConnector)
            // Few, so that the reason of a failure comes back before the time of the request is over.
            // The caller tries again later.
            .with_retry(RetryConfig {
                max_retries: 3,
                retry_timeout: config.request_timeout / 2,
                ..RetryConfig::default()
            });
        if let Some(tok) = &config.session_token {
            builder = builder.with_token(tok.expose_secret());
        }
        let store: Arc<dyn ObjectStore> = Arc::new(
            builder
                .build()
                .map_err(|_| Error::new(ErrorKind::InvalidConfig, "failed to build S3 client"))?,
        );
        let prefix = config.prefix.trim_matches('/').to_owned();
        let timeout = config.request_timeout;
        let healthy = Arc::new(AtomicBool::new(true));
        let worker_healthy = Arc::clone(&healthy);
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Cmd>();

        let handle = std::thread::Builder::new()
            .name("nerofs-s3-rt".to_owned())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    worker_healthy.store(false, Ordering::Release);
                    return;
                };
                let worker = Arc::new(Worker {
                    store,
                    prefix,
                    timeout,
                    healthy: worker_healthy,
                });
                // Requests run side by side: a read must not wait for an upload that hangs.
                rt.block_on(async move {
                    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT_REQUESTS));
                    while let Some(cmd) = rx.recv().await {
                        let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
                            break;
                        };
                        if worker_cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let worker = Arc::clone(&worker);
                        tokio::spawn(async move {
                            worker.run(cmd).await;
                            drop(slot);
                        });
                    }
                });
            })
            .map_err(|e| {
                Error::new(ErrorKind::Io, "cannot spawn S3 runtime thread").with_source(e)
            })?;

        Ok(Self {
            tx: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(handle)),
            healthy,
            cancelled,
        })
    }

    fn send(&self, cmd: Cmd) -> Result<()> {
        let guard = self
            .tx
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "S3 sender lock poisoned"))?;
        let tx = guard
            .as_ref()
            .ok_or_else(|| Error::new(ErrorKind::Unavailable, "S3 store shut down"))?;
        tx.send(cmd)
            .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 runtime thread exited"))
    }

    /// Submits a non-blocking PUT returning a [`RemoteHandle`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] if the worker channel is closed.
    pub fn put_object_async(
        &self,
        key: &str,
        body: &[u8],
        opts: PutOpts,
    ) -> Result<RemoteHandle<PutReceipt>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send(Cmd::Put {
            key: key.to_owned(),
            body: body.to_vec(),
            opts,
            reply,
        })?;
        Ok(RemoteHandle { rx })
    }
}

impl Drop for S3RemoteStore {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut th) = self.thread.lock()
            && let Some(h) = th.take()
        {
            let _ = h.join();
        }
    }
}

/// What every request needs.
struct Worker {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    timeout: Duration,
    healthy: Arc<AtomicBool>,
}

impl Worker {
    async fn run(&self, cmd: Cmd) {
        let (store, prefix, timeout) = (&*self.store, self.prefix.as_str(), self.timeout);
        match cmd {
            Cmd::Put {
                key,
                body,
                opts,
                reply,
            } => self.answer(
                &reply,
                handle_put(store, prefix, &key, body, opts, timeout).await,
            ),
            Cmd::GetRange {
                key,
                start,
                len,
                reply,
            } => self.answer(
                &reply,
                handle_get_range(store, prefix, &key, start, len, timeout).await,
            ),
            Cmd::Get { key, reply } => {
                self.answer(&reply, handle_get(store, prefix, &key, timeout).await);
            }
            Cmd::Head { key, reply } => {
                self.answer(&reply, handle_head(store, prefix, &key, timeout).await);
            }
            Cmd::Delete { key, reply } => {
                self.answer(&reply, handle_delete(store, prefix, &key, timeout).await);
            }
            Cmd::List {
                prefix: list_prefix,
                after,
                limit,
                reply,
            } => self.answer(
                &reply,
                handle_list(
                    store,
                    prefix,
                    &list_prefix,
                    after.as_deref(),
                    limit,
                    timeout,
                )
                .await,
            ),
        }
    }

    fn answer<T>(&self, reply: &mpsc::SyncSender<Result<T>>, res: Result<T>) {
        let offline = matches!(&res, Err(e) if e.kind() == ErrorKind::Unavailable);
        self.healthy.store(!offline, Ordering::Release);
        // The caller may have given up.
        let _ = reply.send(res);
    }
}

async fn handle_put(
    store: &dyn ObjectStore,
    prefix: &str,
    key: &str,
    body: Vec<u8>,
    opts: PutOpts,
    timeout: Duration,
) -> Result<PutReceipt> {
    let path = join_prefix(prefix, key)?;
    let size = body.len() as u64;
    let put_opts = PutOptions {
        mode: if opts.if_not_exists {
            PutMode::Create
        } else {
            PutMode::Overwrite
        },
        ..PutOptions::default()
    };
    let res = tokio::time::timeout(
        timeout,
        store.put_opts(&path, PutPayload::from(body), put_opts),
    )
    .await
    .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 put timed out"))?
    .map_err(|e| map_os_err("put", &e))?;
    Ok(PutReceipt {
        etag: res.e_tag.unwrap_or_default(),
        version_id: res.version,
        size,
    })
}

async fn handle_get_range(
    store: &dyn ObjectStore,
    prefix: &str,
    key: &str,
    start: u64,
    len: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let path = join_prefix(prefix, key)?;
    let end = start
        .checked_add(len as u64)
        .ok_or_else(|| Error::new(ErrorKind::InvalidArgument, "S3 range overflows u64"))?;
    let bytes = tokio::time::timeout(timeout, store.get_range(&path, start..end))
        .await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 get_range timed out"))?
        .map_err(|e| map_os_err("get_range", &e))?;
    if bytes.len() != len {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "S3 ranged GET returned fewer bytes than requested",
        ));
    }
    Ok(bytes.to_vec())
}

async fn handle_get(
    store: &dyn ObjectStore,
    prefix: &str,
    key: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let path = join_prefix(prefix, key)?;
    let bytes = tokio::time::timeout(timeout, async {
        let res = store.get(&path).await.map_err(|e| map_os_err("get", &e))?;
        res.bytes().await.map_err(|e| map_os_err("get body", &e))
    })
    .await
    .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 get timed out"))??;
    Ok(bytes.to_vec())
}

async fn handle_head(
    store: &dyn ObjectStore,
    prefix: &str,
    key: &str,
    timeout: Duration,
) -> Result<ObjectMeta> {
    let path = join_prefix(prefix, key)?;
    let meta = tokio::time::timeout(timeout, store.head(&path))
        .await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 head timed out"))?
        .map_err(|e| map_os_err("head", &e))?;
    Ok(ObjectMeta {
        key: strip_prefix(prefix, meta.location.as_ref()),
        size: meta.size,
        etag: meta.e_tag.unwrap_or_default(),
        version_id: meta.version,
    })
}

async fn handle_delete(
    store: &dyn ObjectStore,
    prefix: &str,
    key: &str,
    timeout: Duration,
) -> Result<()> {
    let path = join_prefix(prefix, key)?;
    let done = tokio::time::timeout(timeout, store.delete(&path))
        .await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 delete timed out"))?;
    match done.map_err(|e| map_os_err("delete", &e)) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

async fn handle_list(
    store: &dyn ObjectStore,
    root_prefix: &str,
    list_prefix: &str,
    after: Option<&str>,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<ObjectMeta>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let start = join_prefix(root_prefix, list_prefix)?;
    let mut objects = match after {
        Some(a) => store.list_with_offset(Some(&start), &join_prefix(root_prefix, a)?),
        None => store.list(Some(&start)),
    };
    // Keys arrive in order, so the first `limit` are the page. The timeout covers the whole call:
    // a store that ignores the offset or never ends the listing cannot hold the caller.
    let page = async {
        let mut out: Vec<ObjectMeta> = Vec::new();
        while out.len() < limit {
            let Some(next) = poll_fn(|cx| objects.as_mut().poll_next(cx)).await else {
                break;
            };
            let obj = next.map_err(|e| map_os_err("list", &e))?;
            let key = strip_prefix(root_prefix, obj.location.as_ref());
            if !key.starts_with(list_prefix) || after.is_some_and(|a| key.as_str() <= a) {
                continue;
            }
            if out.last().is_some_and(|last| last.key >= key) {
                return Err(Error::new(
                    ErrorKind::Io,
                    "S3 list: the store returned keys out of order",
                ));
            }
            out.push(ObjectMeta {
                key,
                size: obj.size,
                etag: obj.e_tag.unwrap_or_default(),
                version_id: obj.version,
            });
        }
        Ok(out)
    };
    tokio::time::timeout(timeout, page)
        .await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 list timed out"))?
}

impl RemoteStore for S3RemoteStore {
    fn caps(&self) -> RemoteCaps {
        RemoteCaps {
            ranged_reads: true,
            conditional_put: true,
            versioning: true,
        }
    }

    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt> {
        self.put_object_async(key, body, opts)?.wait()
    }

    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send(Cmd::GetRange {
            key: key.to_owned(),
            start,
            len,
            reply,
        })?;
        RemoteHandle { rx }.wait()
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send(Cmd::Get {
            key: key.to_owned(),
            reply,
        })?;
        RemoteHandle { rx }.wait()
    }

    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send(Cmd::Head {
            key: key.to_owned(),
            reply,
        })?;
        RemoteHandle { rx }.wait()
    }

    fn delete_object(&self, key: &str) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send(Cmd::Delete {
            key: key.to_owned(),
            reply,
        })?;
        RemoteHandle { rx }.wait()
    }

    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send(Cmd::List {
            prefix: prefix.to_owned(),
            after: after.map(str::to_owned),
            limit,
            reply,
        })?;
        RemoteHandle { rx }.wait()
    }

    fn health(&self) -> RemoteHealth {
        if self.healthy.load(std::sync::atomic::Ordering::Acquire) {
            RemoteHealth::Healthy
        } else {
            RemoteHealth::Unavailable
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    use super::super::remote::RemoteSecret;
    use super::*;

    fn config(endpoint: String) -> S3Config {
        S3Config {
            endpoint,
            bucket: "b".to_owned(),
            region: "us-east-1".to_owned(),
            prefix: String::new(),
            access_key_id: RemoteSecret::new("id"),
            secret_access_key: RemoteSecret::new("test"),
            session_token: None,
            allow_insecure_http_lab: true,
            force_path_style: true,
            request_timeout: Duration::from_secs(600),
            ca_pem: None,
        }
    }

    /// Answers each request with `answer`; then sends `b` until the client closes, if `endless`.
    fn store_that_answers(answer: String, endless: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, answer) = (stream.unwrap(), answer.clone());
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(stream.try_clone().unwrap());
                    let (mut line, mut len) = (String::new(), 0);
                    while lines.read_line(&mut line).unwrap_or(0) > 2 {
                        let lower = line.to_ascii_lowercase();
                        if let Some(n) = lower.strip_prefix("content-length:") {
                            len = n.trim().parse().unwrap();
                        }
                        line.clear();
                    }
                    lines.read_exact(&mut vec![0; len]).ok();
                    stream.write_all(answer.as_bytes()).ok();
                    // At most 64 MiB, so that a client that reads on fails the test and not the machine.
                    let mut left = if endless { 1024 } else { 0 };
                    while left > 0 && stream.write_all(&[b'b'; 64 << 10]).is_ok() {
                        left -= 1;
                    }
                });
            }
        });
        endpoint
    }

    const OBJECT: &str = "ETag: \"e\"\r\nLast-Modified: Tue, 22 Dec 2026 10:00:00 GMT\r\n\
                          Content-Range: bytes 0-3/8\r\n";

    /// The process must survive an answer of any length to any request. `object_store` allocates by
    /// `Content-Length` before the bytes come, and ends the process if that fails.
    #[test]
    fn no_answer_is_read_beyond_what_was_asked_for() {
        for status in ["200 OK", "206 Partial Content", "404 X", "500 X"] {
            for length in ["Content-Length: 1000000000000", "Connection: close"] {
                let head = format!("HTTP/1.1 {status}\r\n{OBJECT}{length}\r\n\r\n");
                let endpoint = store_that_answers(head, true);
                let store = S3RemoteStore::open(&config(endpoint)).unwrap();
                let too_long = |e: Error| {
                    assert_eq!(e.kind(), ErrorKind::Corrupt, "{status}, {length}: {e}");
                };
                if status.starts_with("200") {
                    too_long(store.list_objects("p", None, 5).unwrap_err());
                } else {
                    // Without a length, 206 is refused for that.
                    let e = store.get_range("k", 0, 4).unwrap_err();
                    if !(status.starts_with("206") && length.starts_with("Conn")) {
                        too_long(e);
                    }
                }
                if !status.starts_with('2') {
                    let put = store.put_object("k", b"x", PutOpts::default());
                    too_long(put.unwrap_err());
                    too_long(store.list_objects("p", None, 5).unwrap_err());
                }
            }
        }
    }

    #[test]
    fn answers_of_the_store_are_named_for_what_they_are() {
        use ErrorKind::{AlreadyExists, Io, NotFound, PermissionDenied, Unavailable};
        for (status, code, kind, says) in [
            (403, "InvalidAccessKeyId", PermissionDenied, "credentials"),
            (
                403,
                "SignatureDoesNotMatch",
                PermissionDenied,
                "credentials",
            ),
            (403, "RequestTimeTooSkewed", PermissionDenied, "clock"),
            (403, "AccessDenied", PermissionDenied, "access denied"),
            (400, "ExpiredToken", PermissionDenied, "credentials"),
            (400, "RequestTimeout", Unavailable, "timed out"),
            (400, "InvalidRequest", Io, "HTTP 400"),
            (301, "PermanentRedirect", Io, "elsewhere"),
            (404, "NoSuchBucket", PermissionDenied, "bucket"),
            (404, "NoSuchKey", NotFound, "not found"),
            (412, "PreconditionFailed", AlreadyExists, "exists"),
            (503, "SlowDown", Unavailable, "busy"),
            (502, "Certificate", Unavailable, "HTTP 502"),
        ] {
            let body = format!("<Error><Code>{code}</Code><Message>private</Message></Error>");
            let len = body.len();
            let endpoint = store_that_answers(
                format!("HTTP/1.1 {status} X\r\nContent-Length: {len}\r\n\r\n{body}"),
                false,
            );
            let mut config = config(endpoint);
            config.request_timeout = Duration::from_secs(4);
            let store = S3RemoteStore::open(&config).unwrap();
            let e = store.put_object("k", b"x", PutOpts::default()).unwrap_err();
            assert_eq!(e.kind(), kind, "{status} {code}: {e}");
            assert!(e.to_string().contains(says), "{status} {code}: {e}");
            assert!(!format!("{e:?}").contains("private"), "{e:?}");
        }
    }

    /// The name of the bucket is part of the text of the error.
    #[test]
    fn an_outage_is_not_mistaken_for_a_bad_certificate() {
        let mut config = config("http://127.0.0.1:1".to_owned());
        config.bucket = "certificates".to_owned();
        config.request_timeout = Duration::from_secs(2);
        #[expect(clippy::disallowed_methods, reason = "it times a real connection")]
        let start = std::time::Instant::now();
        let store = S3RemoteStore::open(&config).unwrap();
        let e = store.get_range("k", 0, 4).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unavailable, "{e}");
        assert!(e.to_string().contains("does not answer"), "{e}");
        // The reason comes back before the time of the request is over.
        assert!(start.elapsed() < config.request_timeout, "{e}");
    }

    /// A store that never answers an upload and answers every range read with four bytes.
    fn store_with_hanging_uploads() -> (String, mpsc::Receiver<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (seen, uploads) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (stream, seen) = (stream.unwrap(), seen.clone());
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(&stream);
                    let mut request = String::new();
                    lines.read_line(&mut request).unwrap();
                    if request.starts_with("PUT") {
                        seen.send(()).unwrap();
                        // Keeps the connection open without an answer.
                        std::io::copy(&mut lines, &mut std::io::sink()).ok();
                        return;
                    }
                    let mut line = String::new();
                    while lines.read_line(&mut line).unwrap() > 2 {
                        line.clear();
                    }
                    (&stream)
                        .write_all(
                            b"HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\n\
                              Content-Range: bytes 0-3/8\r\nETag: \"e\"\r\n\
                              Last-Modified: Tue, 22 Dec 2026 10:00:00 GMT\r\n\
                              Connection: close\r\n\r\ndata",
                        )
                        .unwrap();
                });
            }
        });
        (url, uploads)
    }

    #[test]
    fn a_read_does_not_wait_for_an_upload_that_hangs() {
        let (endpoint, uploads) = store_with_hanging_uploads();
        let store = S3RemoteStore::open(&config(endpoint)).unwrap();
        let _upload = store
            .put_object_async("k", b"12345678", PutOpts::default())
            .unwrap();
        uploads.recv().unwrap();
        assert_eq!(store.get_range("k", 0, 4).unwrap(), b"data");
        // Dropping the store does not wait for the upload either.
        drop(store);
    }
}
