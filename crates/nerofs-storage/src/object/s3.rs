// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Feature-gated S3-compatible [`RemoteStore`] backed by `object_store` on one private tokio
//! runtime thread (`Q2-21`, `WP-2.2a`, `TM-CX-02`, `TM-CR-05`, `TM-CR-08`).
//!
//! Uses `rustls` + `aws-lc-rs` (no OpenSSL) and exposes **no** TLS certificate-verification bypass
//! flag (`TM-CR-08`).

use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use nerofs_core::{Error, ErrorKind, Result};
use object_store::aws::AmazonS3Builder;
use object_store::path::Path as ObjectPath;
use object_store::{
    Certificate, ClientOptions, GetOptions, GetResult, ObjectStore, ObjectStoreExt, PutMode,
    PutOptions, PutPayload, RetryConfig,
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

fn map_os_err(op: &str, err: &object_store::Error) -> Error {
    match err {
        object_store::Error::NotFound { .. } => {
            Error::new(ErrorKind::NotFound, format!("S3 {op}: object not found"))
        }
        object_store::Error::AlreadyExists { .. } | object_store::Error::Precondition { .. } => {
            Error::new(ErrorKind::AlreadyExists, format!("S3 {op}: already exists"))
        }
        object_store::Error::PermissionDenied { .. }
        | object_store::Error::Unauthenticated { .. } => Error::new(
            ErrorKind::PermissionDenied,
            format!("S3 {op}: access denied"),
        ),
        object_store::Error::InvalidPath { .. } => {
            Error::new(ErrorKind::InvalidArgument, format!("S3 {op}: invalid path"))
        }
        object_store::Error::NotSupported { .. } => Error::new(
            ErrorKind::Unsupported,
            format!("S3 {op}: operation unsupported"),
        ),
        _ => {
            let (kind, why) = classify(err);
            Error::new(kind, format!("S3 {op}: {why}"))
        }
    }
}

/// S3 error codes that mean the credentials do not work, whatever the HTTP status is.
const CREDENTIAL_CODES: [&str; 7] = [
    "ExpiredToken",
    "InvalidToken",
    "TokenRefreshRequired",
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "AuthorizationHeaderMalformed",
    "RequestTimeTooSkewed",
];

/// Kind and description of an error that has no variant of its own. The text of the server is not
/// repeated: it is data of the other side.
fn classify(err: &object_store::Error) -> (ErrorKind, String) {
    let chain = || std::iter::successors(Some(err as &dyn std::error::Error), |e| e.source());
    let answer = chain().find_map(|e| e.downcast_ref::<object_store::RetryError>());
    if let Some(status) = answer.and_then(object_store::RetryError::status) {
        let body = answer.and_then(|a| a.body()).unwrap_or_default();
        let code = CREDENTIAL_CODES
            .iter()
            .find(|c| body.contains(&format!("<Code>{c}</Code>")));
        if let Some(code) = code {
            return (
                ErrorKind::PermissionDenied,
                format!("credentials refused ({code})"),
            );
        }
        let status = status.as_u16();
        // 200: a server may answer so and report an error in the body.
        let transient = matches!(status, 200 | 408 | 429 | 500..=599);
        return if transient {
            (
                ErrorKind::Unavailable,
                format!("transient backend error (HTTP {status})"),
            )
        } else {
            (ErrorKind::Io, format!("backend error (HTTP {status})"))
        };
    }
    let text = chain().map(|e| e.to_string().to_ascii_lowercase());
    let text = text.collect::<Vec<_>>().join("\n");
    let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
    if has(&["certificate"]) {
        // Waiting does not help, so this must not look like a store that is down.
        return (
            ErrorKind::PermissionDenied,
            "the certificate of the store is not accepted (check the endpoint and ca_file)"
                .to_owned(),
        );
    }
    if answer.is_some() || has(&["timeout", "timed out", "connection", "network"]) {
        return (
            ErrorKind::Unavailable,
            "the store does not answer".to_owned(),
        );
    }
    (ErrorKind::Io, "backend error".to_owned())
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
    let opts = GetOptions::new().with_range(Some(start..end));
    let bytes = tokio::time::timeout(timeout, async {
        let res = store.get_opts(&path, opts).await;
        read_body(res.map_err(|e| map_os_err("get_range", &e))?, len).await
    })
    .await
    .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 get_range timed out"))??;
    if bytes.len() != len {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "S3 ranged GET returned fewer bytes than requested",
        ));
    }
    Ok(bytes)
}

/// Reads an answer of at most `limit` bytes. It stops at the first byte too many: the length is up to
/// the store, and must not decide how much memory this server uses.
async fn read_body(res: GetResult, limit: usize) -> Result<Vec<u8>> {
    let mut parts = res.into_stream();
    let mut body = Vec::new();
    while let Some(part) = poll_fn(|cx| parts.as_mut().poll_next(cx)).await {
        let part = part.map_err(|e| map_os_err("get body", &e))?;
        if part.len() > limit - body.len() {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "the S3 store returned more bytes than requested",
            ));
        }
        body.extend_from_slice(&part);
    }
    Ok(body)
}

async fn handle_get(
    store: &dyn ObjectStore,
    prefix: &str,
    key: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let path = join_prefix(prefix, key)?;
    tokio::time::timeout(timeout, async {
        let res = store.get(&path).await.map_err(|e| map_os_err("get", &e))?;
        let size = usize::try_from(res.meta.size)
            .map_err(|_| Error::new(ErrorKind::Corrupt, "S3 object size overflows usize"))?;
        read_body(res, size).await
    })
    .await
    .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 get timed out"))?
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
    match tokio::time::timeout(timeout, store.delete(&path))
        .await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "S3 delete timed out"))?
    {
        Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
        Err(e) => Err(map_os_err("delete", &e)),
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
    use std::io::{BufRead, BufReader, Write};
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

    /// The store names the four bytes that were asked for, then sends without end.
    #[test]
    fn an_answer_longer_than_the_range_is_not_read_to_its_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while lines.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            stream
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/8\r\n\
                      ETag: \"e\"\r\nLast-Modified: Tue, 22 Dec 2026 10:00:00 GMT\r\n\
                      Content-Length: 1000000000000\r\n\r\n",
                )
                .unwrap();
            // Ends when the client closes the connection.
            while stream.write_all(b"data").is_ok() {}
        });
        let store = S3RemoteStore::open(&config(endpoint)).unwrap();
        let e = store.get_range("k", 0, 4).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
        server.join().unwrap();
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
