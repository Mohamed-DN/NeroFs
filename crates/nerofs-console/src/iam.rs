// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The shared sign-in: the one server that this page talks to, the attempts that are on their way, and the
//! questions whether somebody may stay (ADR-0022, "The shared sign-in").

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use crate::auth::{Door, Held, Moment, Stay, place};
use crate::config::Login;
use crate::goal::Goal;
use crate::model::Reason;
use crate::oidc::{self, Bad, Claims, Connection, Secrets, Tokens};
use crate::secret::{self, fingerprint};
use crate::store::{self, Link};

/// Time for one question, with everything.
const PATIENCE: Duration = Duration::from_secs(5);
/// Longest answer.
const MAX_ANSWER: usize = 64 * 1024;
/// Longest secret, and longest list of authorities.
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// How long somebody may take at the shared sign-in.
const ATTEMPT_LASTS: Duration = Duration::from_secs(600);
/// Attempts that are remembered, all and of one address.
const MAX_ATTEMPTS: usize = 256;
const MAX_FROM_ONE: usize = 16;
/// Codes that are exchanged at the same time.
const MAX_EXCHANGES: usize = 8;
/// Wrong codes of the app that an owner has for one attempt.
pub const CODES: u8 = 3;

/// How often the shared sign-in is asked whether somebody may stay.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// After so long without an answer it is asked again.
    pub ask: Duration,
    /// After so long without a good one the session ends.
    pub end: Duration,
    /// So long after a question that failed it is left alone.
    pub rest: Duration,
}

impl Pace {
    /// A block at the shared sign-in works here after 15 minutes at the latest. The five between leave time for a
    /// restart there.
    pub const USUAL: Self = Self {
        ask: Duration::from_secs(600),
        end: Duration::from_secs(900),
        rest: Duration::from_secs(20),
    };
}

/// What an owner has to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// It signs with a key that nobody accepted.
    NewKey,
    /// It does not accept our secret, or our questions.
    Secret,
    /// It did not answer the last time.
    Silent,
    /// Our file with the secret, or the one with the authorities, cannot be used.
    Files,
    /// What an owner accepted cannot be read, so it is off.
    Damaged,
}

/// Why an owner cannot read its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoKeys {
    /// Nothing is there, or nothing lets us through.
    Unreachable,
    /// Something is there, but no authority that we trust says that it is the right one.
    Certificate,
    /// It answered something else.
    Answer,
    /// Our file with the secret, or the one with the authorities, cannot be used.
    Files,
}

/// A question without a useful answer.
struct Silence {
    why: NoKeys,
    /// For the log.
    text: String,
}

impl From<String> for Silence {
    fn from(text: String) -> Self {
        Self {
            why: NoKeys::Answer,
            text,
        }
    }
}

impl std::fmt::Display for Silence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// Why an attempt begins.
#[derive(Clone)]
pub enum Purpose {
    /// Somebody wants to come in, and to open this page. It stays here: they are not told of it there.
    SignIn {
        /// The page.
        goal: Goal,
        /// When they began, in seconds.
        began: i64,
        /// Whether they were sent there once more, to prove again who they are.
        again: bool,
    },
    /// Somebody who is signed in connects their account.
    Connect {
        /// The token of their session.
        token: String,
        /// When they began, in seconds.
        asked: i64,
    },
}

/// Somebody who is on their way through the shared sign-in.
pub enum Attempt {
    /// The browser was sent there.
    Away(Purpose, Secrets),
    /// An owner came back, and the code of the app is missing.
    Code {
        /// Who it is.
        link: Link,
        /// What was accepted when they came back.
        mark: String,
        /// For the session.
        nonce: String,
        /// For the session.
        refresh: String,
        /// When the shared sign-in said so.
        good: Instant,
        /// How many codes they may still try.
        left: u8,
        /// The page that they asked for.
        goal: Goal,
    },
}

struct Waiting {
    from: IpAddr,
    since: Instant,
    attempt: Attempt,
}

/// The shared sign-in as this page is set up for it.
pub struct Iam {
    /// The configuration.
    pub login: Login,
    pace: Pace,
    /// `None` if one of its files cannot be used. What an owner accepted counts all the same: whoever has to come
    /// in there does not get in with a password only because a file is missing.
    client: Option<Client>,
    file: PathBuf,
    connection: Mutex<Option<Arc<Connection>>>,
    /// What an owner is looking at before they accept it.
    found: Mutex<Option<Connection>>,
    attempts: Mutex<HashMap<String, Waiting>>,
    trouble: Mutex<Option<Trouble>>,
    exchanges: Semaphore,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How a question ended.
enum Answer {
    /// Yes, and here is what they said.
    Tokens(Box<Tokens>),
    /// This code or this token is worth nothing any more.
    Over,
    /// They do not know us or refuse the question itself.
    Refused,
    /// Nothing useful came back.
    Silent,
}

impl Iam {
    /// Reads the secret, the authorities, and what an owner accepted. Without the first two nobody comes in there,
    /// but the page opens, because the password of an owner is the way in when the shared sign-in fails. If what an
    /// owner accepted cannot be read, it is off until an owner decides again; the file stays as it is until then.
    #[must_use]
    pub fn open(login: Login, dir: &Path, pace: Pace) -> Self {
        let file = dir.join("login.json");
        let read = store::read::<Connection>(&file).inspect_err(|e| {
            tracing::error!(
                "{} is off, because what an owner accepted cannot be read ({}): {e}",
                login.name,
                file.display()
            );
        });
        let damaged = read.is_err().then_some(Trouble::Damaged);
        let connection = read
            .ok()
            .flatten()
            // Another server in the configuration is another shared sign-in.
            .filter(|c| c.issuer == login.issuer && c.client == login.client_id);
        let client = Client::new(&login)
            .inspect_err(|e| tracing::error!("nobody can sign in through {}: {e}", login.name))
            .ok();
        Self {
            trouble: Mutex::new(damaged.or(client.is_none().then_some(Trouble::Files))),
            client,
            login,
            pace,
            file,
            connection: Mutex::new(connection.map(Arc::new)),
            found: Mutex::new(None),
            attempts: Mutex::new(HashMap::new()),
            exchanges: Semaphore::new(MAX_EXCHANGES),
        }
    }

    /// What an owner accepted, if it is on.
    #[must_use]
    pub fn connection(&self) -> Option<Arc<Connection>> {
        lock(&self.connection).clone()
    }

    /// What is wrong with it.
    #[must_use]
    pub fn trouble(&self) -> Option<Trouble> {
        *lock(&self.trouble)
    }

    fn says(&self, trouble: Option<Trouble>) {
        let mut now = lock(&self.trouble);
        // Only an owner's word ends this one.
        if *now != Some(Trouble::NewKey) || trouble == Some(Trouble::NewKey) {
            *now = trouble;
        }
    }

    fn client(&self) -> Result<&Client, Silence> {
        self.client.as_ref().ok_or_else(|| Silence {
            why: NoKeys::Files,
            text: "its files could not be read at the start".to_owned(),
        })
    }

    /// Asks the shared sign-in who it is, for an owner to look at. Nothing counts yet.
    ///
    /// # Errors
    ///
    /// What to tell the owner. The log has the details.
    pub async fn look(&self) -> Result<Connection, NoKeys> {
        self.read_keys().await.map_err(|e| {
            tracing::warn!("the keys of the shared sign-in cannot be read: {e}");
            e.why
        })
    }

    async fn read_keys(&self) -> Result<Connection, Silence> {
        let client = self.client()?;
        let url = format!("{}/.well-known/openid-configuration", self.login.issuer);
        let d = oidc::discovered(
            &self.login.issuer,
            &self.login.client_id,
            &client.get(&url).await?,
        )?;
        let mut c = d.connection;
        c.keys = oidc::keys(&client.get(&d.keys).await?)?;
        *lock(&self.found) = Some(c.clone());
        Ok(c)
    }

    /// What an owner was shown last and did not accept yet.
    #[must_use]
    pub fn found(&self) -> Option<Connection> {
        lock(&self.found).clone()
    }

    /// Whether `mark` is what an owner was shown last.
    #[must_use]
    pub fn shown(&self, mark: &str) -> bool {
        lock(&self.found).as_ref().is_some_and(|c| c.mark() == mark)
    }

    /// Turns on what an owner looked at; `mark` says that they saw exactly this. Blocks for the disk.
    ///
    /// # Errors
    ///
    /// If the disk does not take it. `false` if it is not what was shown last.
    pub fn accept(&self, mark: &str, passwords: bool, by: &str, m: &Moment) -> io::Result<bool> {
        let Some(mut c) = lock(&self.found).take_if(|c| c.mark() == mark) else {
            return Ok(false);
        };
        c.passwords = passwords;
        by.clone_into(&mut c.by);
        // Never the time of the one before: accepted anew is another mark, also within a second.
        let before = self.connection().map_or(0, |b| b.at.saturating_add(1));
        c.at = m.now.max(before);
        store::replace(&self.file, &c)?;
        *lock(&self.connection) = Some(Arc::new(c));
        *lock(&self.trouble) = None;
        Ok(true)
    }

    /// Turns it off. Blocks for the disk.
    ///
    /// # Errors
    ///
    /// If the disk does not take it.
    pub fn turn_off(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        *lock(&self.connection) = None;
        *lock(&self.trouble) = self.client.is_none().then_some(Trouble::Files);
        lock(&self.attempts).clear();
        Ok(())
    }

    /// Remembers an attempt: the token for the cookie that binds it to this browser.
    ///
    /// # Errors
    ///
    /// If the system has no random numbers.
    pub fn remember(&self, attempt: Attempt, from: IpAddr) -> Result<String, secret::Failed> {
        let token = secret::token()?;
        let (now, from) = (Instant::now(), place(from));
        let mut all = lock(&self.attempts);
        all.retain(|_, w| now.saturating_duration_since(w.since) < ATTEMPT_LASTS);
        let mine = all.values().filter(|w| w.from == from).count();
        // Whoever crowds this loses their own first.
        let full = |w: &Waiting| (mine >= MAX_FROM_ONE && w.from == from) || mine < MAX_FROM_ONE;
        if mine >= MAX_FROM_ONE || all.len() >= MAX_ATTEMPTS {
            let oldest = all
                .iter()
                .filter(|(_, w)| full(w))
                .min_by_key(|(_, w)| w.since);
            if let Some(oldest) = oldest.map(|(k, _)| k.clone()) {
                all.remove(&oldest);
            }
        }
        let waiting = Waiting {
            from,
            since: now,
            attempt,
        };
        all.insert(fingerprint(token.as_bytes()), waiting);
        Ok(token)
    }

    /// The attempt of this browser. It is forgotten, whatever comes of it.
    #[must_use]
    pub fn recall(&self, token: &str) -> Option<Attempt> {
        let w = lock(&self.attempts).remove(&fingerprint(token.as_bytes()))?;
        (w.since.elapsed() < ATTEMPT_LASTS).then_some(w.attempt)
    }

    /// Exchanges the code with which the browser came back.
    ///
    /// # Errors
    ///
    /// Why nobody comes in with it.
    pub async fn exchange(&self, code: &str, s: &Secrets) -> Result<Came, Refused> {
        let c = self.connection().ok_or(Refused::Away)?;
        let Ok(_turn) = self.exchanges.try_acquire() else {
            return Err(Refused::Away);
        };
        let back = self.login.back();
        let answer = self
            .ask(
                &c,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", &back),
                    ("code_verifier", &s.verifier),
                ],
            )
            .await;
        match answer {
            Answer::Tokens(t) => match c.check(&t.id_token, &s.nonce, now()) {
                Ok(claims) => Ok(Came {
                    claims,
                    mark: c.mark(),
                    refresh: t.refresh_token,
                }),
                Err(bad) => {
                    self.forget(t.refresh_token);
                    Err(Refused::Bad(self.bad(bad)))
                }
            },
            Answer::Over => Err(Refused::Over),
            Answer::Refused | Answer::Silent => Err(Refused::Away),
        }
    }

    fn bad(&self, bad: Bad) -> Reason {
        match bad {
            Bad::Key => {
                self.says(Some(Trouble::NewKey));
                Reason::NewKey
            }
            Bad::Token => Reason::BadToken,
        }
    }

    async fn ask(&self, c: &Connection, fields: &[(&str, &str)]) -> Answer {
        #[derive(serde::Deserialize)]
        struct Error {
            error: String,
        }
        let Some(client) = &self.client else {
            return Answer::Silent;
        };
        let (status, body) = match client.post(&c.token, fields).await {
            Ok(answer) => answer,
            Err(e) => {
                tracing::warn!("the shared sign-in does not answer: {e}");
                self.says(Some(Trouble::Silent));
                return Answer::Silent;
            }
        };
        if status == StatusCode::OK {
            // The body holds tokens: not a word of it in the log.
            return match serde_json::from_slice::<Tokens>(&body) {
                Ok(t) if !t.refresh_token.is_empty() => {
                    self.says(None);
                    Answer::Tokens(Box::new(t))
                }
                _ => {
                    tracing::error!(
                        "the shared sign-in sent no id_token or no refresh_token (offline_access)"
                    );
                    self.says(Some(Trouble::Secret));
                    Answer::Refused
                }
            };
        }
        if status.is_client_error() {
            let error = serde_json::from_slice::<Error>(&body).map(|e| e.error);
            if status == StatusCode::BAD_REQUEST && error.is_ok_and(|e| e == "invalid_grant") {
                self.says(None);
                return Answer::Over;
            }
            if status != StatusCode::TOO_MANY_REQUESTS {
                tracing::error!("the shared sign-in refuses us: {status}. Is the secret right?");
                self.says(Some(Trouble::Secret));
                return Answer::Refused;
            }
        }
        tracing::warn!("the shared sign-in answers {status}");
        self.says(Some(Trouble::Silent));
        Answer::Silent
    }

    /// Gives a token back that nobody needs any more, without waiting for it.
    pub fn forget(&self, refresh: String) {
        self.forget_at(self.connection().as_deref(), refresh);
    }

    /// The same to `c`, which may have been turned off since.
    pub fn forget_at(&self, c: Option<&Connection>, refresh: String) {
        let Some(url) = c.and_then(|c| c.revoke.clone()) else {
            return;
        };
        let Some(client) = self.client.clone() else {
            return;
        };
        tokio::spawn(async move {
            let fields = [
                ("token", refresh.as_str()),
                ("token_type_hint", "refresh_token"),
            ];
            if let Err(e) = client.post(&url, &fields).await {
                tracing::debug!("a token was not given back: {e}");
            }
        });
    }

    /// What a new session needs to go on.
    #[must_use]
    pub fn stay(link: Link, mark: String, nonce: String, refresh: String, good: Instant) -> Stay {
        Stay {
            mark,
            link,
            nonce,
            turn: Arc::new(tokio::sync::Mutex::new(Held {
                refresh,
                good,
                tried: good,
            })),
        }
    }

    /// Before a request of the session `token` is answered: asks whether they may stay, if it is time. A session
    /// with a password here is none of its business. Afterwards the door says who it is.
    pub async fn still_welcome(self: &Arc<Self>, door: &Arc<Door>, token: &str, m: &Moment) {
        let (at, theirs, when) = (Arc::clone(door), token.to_owned(), *m);
        let Ok(Some(stay)) = tokio::task::spawn_blocking(move || at.stay(&theirs, &when)).await
        else {
            return;
        };
        let held = Arc::clone(&stay.turn).lock_owned().await;
        let (age, rested) = (held.good.elapsed(), held.tried.elapsed() >= self.pace.rest);
        let early = held.tried == held.good || rested;
        if age < self.pace.ask || (age < self.pace.end && !early) {
            return;
        }
        let (iam, door, token, m) = (Arc::clone(self), Arc::clone(door), token.to_owned(), *m);
        // On its own: if the browser goes away meanwhile, the new token must not be lost with this request.
        let asked = tokio::spawn(async move { iam.renew(&door, &token, &stay, held, &m).await });
        if let Err(e) = asked.await {
            tracing::error!("a question to the shared sign-in broke off: {e}");
        }
    }

    async fn renew(
        &self,
        door: &Arc<Door>,
        token: &str,
        stay: &Stay,
        mut held: tokio::sync::OwnedMutexGuard<Held>,
        m: &Moment,
    ) {
        let end = |why: &'static str| {
            tracing::info!("a session of the shared sign-in ends: {why}");
            let (door, token, m) = (Arc::clone(door), token.to_owned(), *m);
            tokio::task::spawn_blocking(move || door.shared_ended(&token, &m))
        };
        let Some(c) = self.connection() else {
            let _ = end("it is turned off").await;
            return;
        };
        held.tried = Instant::now();
        let fields = [
            ("grant_type", "refresh_token"),
            ("refresh_token", held.refresh.as_str()),
        ];
        let answer = self.ask(&c, &fields).await;
        let over = match answer {
            Answer::Tokens(t) => {
                // First of all: the old one is worth nothing now.
                held.refresh = t.refresh_token;
                match c.check(&t.id_token, &stay.nonce, now()) {
                    Ok(claims) if claims.sub != stay.link.sub => Some("it is about somebody else"),
                    Ok(Claims { role: None, .. }) => Some("no role here any more"),
                    Ok(Claims {
                        role: Some(role), ..
                    }) => {
                        let (door, link, m, mark) =
                            (Arc::clone(door), stay.link.clone(), *m, c.mark());
                        let done =
                            tokio::task::spawn_blocking(move || door.stays(&link, role, &mark, &m))
                                .await;
                        // A role that could not be saved must not go on as the old one.
                        if matches!(done, Ok(Ok(()))) {
                            held.good = held.tried;
                            None
                        } else {
                            Some("the role cannot be saved")
                        }
                    }
                    Err(Bad::Token) => Some("what it signed is not valid"),
                    Err(Bad::Key) => {
                        self.says(Some(Trouble::NewKey));
                        (held.good.elapsed() >= self.pace.end).then_some("it has a new key")
                    }
                }
            }
            Answer::Over => Some("it says so"),
            Answer::Refused | Answer::Silent => {
                (held.good.elapsed() >= self.pace.end).then_some("no answer for too long")
            }
        };
        if let Some(why) = over {
            let _ = end(why).await;
            self.forget_at(Some(&c), held.refresh.clone());
        }
    }
}

/// Somebody whom the shared sign-in confirmed.
pub struct Came {
    /// Who it is there.
    pub claims: Claims,
    /// What was accepted when it was asked.
    pub mark: String,
    /// For the next question.
    pub refresh: String,
}

/// Why nobody comes in with a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The code was used, or is too old.
    Over,
    /// What was signed does not count.
    Bad(Reason),
    /// No answer, or none for us.
    Away,
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// Talks to one server and to no other. It follows no redirect.
#[derive(Clone)]
struct Client {
    tls: TlsConnector,
    name: ServerName<'static>,
    /// As the server wants to be called: without the usual port.
    host: String,
    /// `name:port`, or the address of the configuration.
    to: String,
    home: String,
    basic: String,
}

fn no_keys(e: &(dyn std::error::Error + Send + Sync + 'static)) -> NoKeys {
    let Some(e) = e.downcast_ref::<io::Error>() else {
        return NoKeys::Answer;
    };
    let tls = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::InvalidCertificate(_)) => NoKeys::Certificate,
        Some(_) => NoKeys::Answer,
        None => NoKeys::Unreachable,
    }
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn small(path: &Path) -> io::Result<Vec<u8>> {
    let told = |e: io::Error| other(format!("{}: {e}", path.display()));
    if std::fs::metadata(path).map_err(told)?.len() > MAX_FILE {
        return Err(other(format!("{} is too long", path.display())));
    }
    std::fs::read(path).map_err(told)
}

impl Client {
    fn new(login: &Login) -> io::Result<Self> {
        let secret = small(&login.secret_file)?;
        if std::fs::metadata(&login.secret_file)?.mode() & 0o007 != 0 {
            return Err(other(format!(
                "{} is open to everybody on this machine: chmod 0640",
                login.secret_file.display()
            )));
        }
        let secret = String::from_utf8(secret).map_err(other)?;
        let secret = secret.trim();
        if secret.is_empty() {
            return Err(other(format!("{} is empty", login.secret_file.display())));
        }
        let mut roots = RootCertStore::empty();
        let all = small(&login.ca_file)?;
        for c in CertificateDer::pem_slice_iter(&all) {
            // The lists of the systems hold some that are too odd for us; the others count.
            let _ = roots.add(c.map_err(other)?);
        }
        if roots.is_empty() {
            return Err(other(format!(
                "{} holds no authority",
                login.ca_file.display()
            )));
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let home = oidc::origin(&login.issuer).unwrap_or_default().to_owned();
        let host = home.trim_start_matches("https://").to_owned();
        let (name, port) = host.split_once(':').unwrap_or((&host, "443"));
        Ok(Self {
            tls: TlsConnector::from(Arc::new(tls)),
            name: ServerName::try_from(name.to_owned()).map_err(other)?,
            to: login
                .server
                .map_or_else(|| format!("{name}:{port}"), |a| a.to_string()),
            host,
            home,
            basic: oidc::basic(&login.client_id, secret),
        })
    }

    async fn get(&self, url: &str) -> Result<Vec<u8>, Silence> {
        let (status, body) = self.send(url, None).await?;
        if status == StatusCode::OK {
            Ok(body)
        } else {
            Err(format!("{url} answers {status}").into())
        }
    }

    async fn post(
        &self,
        url: &str,
        fields: &[(&str, &str)],
    ) -> Result<(StatusCode, Vec<u8>), Silence> {
        self.send(url, Some(oidc::form(fields))).await
    }

    async fn send(
        &self,
        url: &str,
        form: Option<String>,
    ) -> Result<(StatusCode, Vec<u8>), Silence> {
        let path = url
            .strip_prefix(&self.home)
            .filter(|p| p.starts_with('/'))
            .ok_or_else(|| "this address is not at the shared sign-in".to_owned())?;
        let mut request = Request::get(path)
            .header(header::HOST, &self.host)
            .header(header::ACCEPT, "application/json");
        if form.is_some() {
            request = request
                .method("POST")
                .header(header::AUTHORIZATION, &self.basic)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        let request = request
            .body(Full::new(Bytes::from(form.unwrap_or_default())))
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(PATIENCE, self.exchange(request))
            .await
            .map_err(|_| Silence {
                why: NoKeys::Unreachable,
                text: format!("{} did not answer in time", self.to),
            })?
            .map_err(|e| Silence {
                why: no_keys(&*e),
                text: format!("{}: {e}", self.to),
            })
    }

    async fn exchange(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
        let stream = TcpStream::connect(&self.to).await?;
        let stream = self.tls.connect(self.name.clone(), stream).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let talk = async {
            let answer = sender.send_request(request).await?;
            let status = answer.status();
            let body = Limited::new(answer.into_body(), MAX_ANSWER)
                .collect()
                .await?;
            Ok((status, body.to_bytes().to_vec()))
        };
        // Together, so that nothing of it goes on after the time is over.
        tokio::pin!(talk);
        tokio::select! {
            done = &mut talk => done,
            ended = connection => {
                ended?;
                talk.await
            }
        }
    }
}
