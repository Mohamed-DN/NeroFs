// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The web server. In this order: the network of the browser, TLS, the name it asked for, for a form the
//! page it came from, who it is, and what they may see. The first "no" ends it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use jiff::Timestamp;
use maud::Html;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use nerofs_api::my::{FIND_LEAST, FIND_MOST, MyShare};
use nerofs_api::story::Story;

use crate::aside::Aside;
use crate::audit::{Question, Record};
use crate::auth::{Arrived, Besides, Came, Denied, Door, Moment, Stay, Who, place};
use crate::config::Config;
use crate::forms::{self, Entry, Typed};
use crate::goal::Goal;
use crate::iam::{self, Attempt, CODES, Iam, NoKeys, Purpose, Refused, Trouble};
use crate::model::{Reason, Role, View};
use crate::names::{self, files, login, network};
use crate::oidc::{self, Connection, Secrets};
use crate::pages::{self, Files, Me, called};
use crate::past::{self, Past};
use crate::permissions::{self, Place};
use crate::secret;
use crate::source::Source;
use crate::store::{Link, Refusal};
use crate::story::{self, Found, Pick};
use crate::text::{self, Lang, Theme, Words};
use crate::trail::Trail;
use crate::versions::{self, Versions, Way};

/// Browsers at one time.
const MAX_CONNECTIONS: usize = 256;
/// Connections of one address at one time.
const MAX_FROM_ONE: usize = 32;
/// Connections of one /64 at one time.
const MAX_FROM_NETWORK: usize = 128;
/// Time for the handshake, for a request head, for a body, and between two requests.
const PATIENCE: Duration = Duration::from_secs(10);
/// Time for a whole connection.
const LONGEST: Duration = Duration::from_secs(300);
/// Largest request head.
const MAX_HEAD: usize = 16 * 1024;
/// Largest form.
pub(crate) const MAX_FORM: usize = 8 * 1024;
/// Deleted files on the first page of the earlier versions.
const LATELY: usize = 10;
/// Rows of a search on one page.
const FOUND: usize = 50;
/// Requests through the public door at one time; the others wait. They have seats of their own, so nobody on
/// the internet takes those of home.
const MAX_PUBLIC: usize = 64;
/// Those of one visitor, or of one /64.
const MAX_VISITOR: usize = 16;
/// The public name is asked for only over TLS, for a year from the last visit.
const ONLY_TLS: HeaderValue = HeaderValue::from_static("max-age=31536000");
/// Nobody keeps a page, and nobody on the way changes it.
const PRIVATE: &str = "no-store, no-transform";
/// In it Cloudflare writes who visits. A visitor cannot: it is replaced on the way.
const VISITOR: HeaderName = HeaderName::from_static("cf-connecting-ip");
/// In it Cloudflare Access says who passed its sign-in. `cloudflared` checks it. Here it only has to be there: that
/// proves nothing, but without it the gate was forgotten, and then nobody gets in instead of everybody.
const GATE: HeaderName = HeaderName::from_static("cf-access-jwt-assertion");
/// Fields of a form.
const MAX_FIELDS: usize = 16;
/// The browser sends a cookie with this prefix only over TLS, and only to the name that set it.
const COOKIE: &str = "__Host-nerofs";
/// What the sign-in page is asked with after a form that came without a session.
const NOT_DONE: &str = "not-done";
/// The cookie of an attempt at the shared sign-in. The browser comes back from another site, so it is not as strict
/// as the one of the session; it is worth nothing after ten minutes or one use.
const ATTEMPT: &str = "__Host-nerofs-login";
/// The cookie of the colours.
const THEME: &str = "__Host-nerofs-theme";
/// The cookie of the language.
const LANGUAGE: &str = "__Host-nerofs-language";
/// The browser runs our own files and nothing else.
const POLICY: &str = "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

type Reply = Response<Full<Bytes>>;
type Form = HashMap<String, String>;

/// What an action asks of somebody who is signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    /// Password and a new code, each time. Being signed in proves nothing here.
    Proof,
    /// The same, of whoever came in without the code of the app. `/people/sessions` only for another owner.
    ProofIfWeak,
    /// Nothing: it only takes away, or only concerns their own browser or their own files.
    Nothing,
    /// It is for whoever is not signed in yet, and has its own rules.
    Entrance,
}

/// Something that the page does.
#[derive(Debug, Clone, Copy)]
pub struct Action {
    /// Where its form goes.
    pub path: &'static str,
    /// Whether it works at home only. Old versions and the record see to that themselves.
    pub home: bool,
    /// What it asks.
    pub asks: Asks,
}

const fn action(path: &'static str, home: bool, asks: Asks) -> Action {
    Action { path, home, asks }
}

/// Everything that the page does. What does not stand here is answered like a page that does not exist, so nobody adds
/// something without deciding what it asks.
pub const ACTIONS: &[Action] = &[
    action("/sign-in", false, Asks::Entrance),
    action("/sign-in/language", false, Asks::Entrance),
    action("/welcome", true, Asks::Entrance),
    action("/join", true, Asks::Entrance),
    action("/oidc/code", true, Asks::Entrance),
    action("/people/invite", true, Asks::Proof),
    action("/people/role", true, Asks::Proof),
    action("/people/again", true, Asks::Proof),
    action("/people/remove", true, Asks::Proof),
    action("/people/shared/look", true, Asks::Nothing),
    action("/people/shared/on", true, Asks::Proof),
    action("/people/shared/off", true, Asks::Proof),
    action("/people/no-code/off", true, Asks::Nothing),
    action("/people/sessions", false, Asks::ProofIfWeak),
    action("/people/cancel", false, Asks::Nothing),
    action("/me/connect", true, Asks::Proof),
    action("/me/disconnect", true, Asks::Proof),
    action("/me/password", true, Asks::Proof),
    action("/me/no-code/on", true, Asks::Proof),
    action("/me/no-code/off", false, Asks::Nothing),
    action("/me/sessions", false, Asks::Nothing),
    action("/me/colours", false, Asks::Nothing),
    action("/me/language", false, Asks::Nothing),
    action("/sign-out", false, Asks::Nothing),
    action("/alert/aside", true, Asks::ProofIfWeak),
    action("/alert/back", true, Asks::Nothing),
    action("/record/open", false, Asks::Proof),
    action("/story/open", false, Asks::Proof),
    action("/permissions/open", false, Asks::Proof),
    action("/past/recover", false, Asks::Nothing),
    action("/past/find/recover", false, Asks::Nothing),
];

/// Everything a request needs.
pub struct Site {
    config: Config,
    door: Arc<Door>,
    source: Source,
    /// Old versions of the files of a person, if the configuration names the socket for them.
    versions: Option<Versions>,
    /// The record of who changed what, if the configuration names the socket for it.
    record: Option<Record>,
    /// The shared sign-in, if the configuration names one.
    iam: Option<Arc<Iam>>,
    /// The requests of each visitor from the internet.
    visitors: Counts,
}

/// Through which door a request comes.
#[derive(Debug, Clone, Copy)]
pub enum Arrival {
    /// The port at home and in NeroNet, from this address.
    Home(IpAddr),
    /// The socket of the tunnel. Who visits stands in a header.
    Public,
}

/// One request, once its name is known to be ours.
struct Visit {
    words: Words,
    host: String,
    moment: Moment,
    token: Option<String>,
    /// The token of an attempt at the shared sign-in.
    attempt: Option<String>,
}

fn reply(
    status: StatusCode,
    kind: &'static str,
    cache: &'static str,
    body: impl Into<Bytes>,
) -> Reply {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    let fixed: [(HeaderName, &'static str); 9] = [
        // NeroNet never opens a console through a link that somebody shares: it knows one by this.
        (HeaderName::from_static("x-nero-console"), "1"),
        (header::CONTENT_TYPE, kind),
        (header::CACHE_CONTROL, cache),
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // Not `no-referrer`: with it browsers send `Origin: null` with our own forms, and `ours` refuses them.
        (header::REFERRER_POLICY, "same-origin"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ),
    ];
    for (name, value) in fixed {
        r.headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    r
}

fn page(status: StatusCode, html: Html) -> Reply {
    reply(
        status,
        "text/html; charset=utf-8",
        PRIVATE,
        html.into_string(),
    )
}

fn plain(status: StatusCode, text: &'static str) -> Reply {
    reply(status, "text/plain; charset=utf-8", PRIVATE, text)
}

fn go(to: &str) -> Reply {
    let mut r = reply(
        StatusCode::SEE_OTHER,
        "text/plain; charset=utf-8",
        PRIVATE,
        "",
    );
    let to = HeaderValue::from_str(to).unwrap_or(HeaderValue::from_static("/"));
    r.headers_mut().insert(header::LOCATION, to);
    r
}

/// With the cookie for `token`, or without any for `None`.
fn with_cookie(mut r: Reply, token: Option<&str>) -> Reply {
    let rest = "Path=/; Secure; HttpOnly; SameSite=Strict";
    let cookie = token.map_or_else(
        || format!("{COOKIE}=; Max-Age=0; {rest}"),
        |t| format!("{COOKIE}={t}; {rest}"),
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        r.headers_mut().append(header::SET_COOKIE, value);
    }
    r
}

/// Binds an attempt at the shared sign-in to this browser, or forgets it.
fn with_attempt(mut r: Reply, token: Option<&str>) -> Reply {
    let (value, age) = token.map_or(("", 0), |t| (t, 600));
    let text = format!("{ATTEMPT}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}");
    if let Ok(value) = HeaderValue::from_str(&text) {
        r.headers_mut().append(header::SET_COOKIE, value);
    }
    r
}

/// The colours somebody chose in this browser. The cookie holds nothing else, and any other text in it means
/// the colours of the device.
fn theme(headers: &HeaderMap) -> Theme {
    Theme::named(&cookie(headers, THEME).unwrap_or_default())
}

/// Keeps in this browser how pages look or speak, for a year. `value` is one of ours.
fn with_choice(mut r: Reply, name: &str, value: &'static str) -> Reply {
    let cookie =
        format!("{name}={value}; Max-Age=31536000; Path=/; Secure; HttpOnly; SameSite=Strict");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        r.headers_mut().insert(header::SET_COOKIE, value);
    }
    r
}

fn asset(path: &str) -> Option<Reply> {
    const DAY: &str = "public, max-age=600, no-transform";
    let (kind, body): (_, &'static [u8]) = match path {
        "console.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/console.css"),
        ),
        "console.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/console.js"),
        ),
        "icon.svg" => ("image/svg+xml", include_bytes!("../assets/icon.svg")),
        "familjen.woff2" => ("font/woff2", include_bytes!("../assets/familjen.woff2")),
        _ => return None,
    };
    Some(reply(StatusCode::OK, kind, DAY, body))
}

/// `a=b&c=d` as a browser sends it. `None` if it is not that.
pub(crate) fn fields(text: &str) -> Option<Form> {
    let mut form = Form::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=')?;
        // A name twice could be read in two ways.
        if form.len() == MAX_FIELDS || form.insert(decoded(name)?, decoded(value)?).is_some() {
            return None;
        }
    }
    Some(form)
}

fn decoded(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let digit = |b: Option<u8>| char::from(b?).to_digit(16);
                u8::try_from(digit(bytes.next())? * 16 + digit(bytes.next())?).ok()?
            }
            b => b,
        });
    }
    String::from_utf8(out).ok()
}

fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    let first = all.next()?.to_str().ok()?;
    all.next().is_none().then_some(first)
}

/// The host without its port, in lower case.
fn bare(host: &str) -> String {
    let name = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    name.to_ascii_lowercase()
}

/// Whether a form comes from one of our own pages. The browser says so, and a page of somebody else
/// cannot make it lie. A request that says nothing about it is refused.
fn from_our_page(headers: &HeaderMap, host: &str) -> bool {
    let site = headers.get("sec-fetch-site").map(|v| v == "same-origin");
    let origin = headers.get(header::ORIGIN).map(|v| {
        v.to_str()
            .is_ok_and(|o| o.eq_ignore_ascii_case(&format!("https://{host}")))
    });
    site != Some(false) && origin != Some(false) && (site.is_some() || origin.is_some())
}

/// Keeps the language that a form chose, if it is one of ours.
fn spoken(r: Reply, form: &Form) -> Reply {
    match Lang::named(field(form, "language")) {
        Some(l) => with_choice(r, LANGUAGE, l.code()),
        None => r,
    }
}

/// The language somebody chose in this browser; without a choice the one that the browser asks for.
fn language(headers: &HeaderMap, otherwise: Lang) -> Lang {
    if let Some(chosen) = cookie(headers, LANGUAGE).and_then(|c| Lang::named(&c)) {
        return chosen;
    }
    let asked = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let mut ours = asked.split(',').filter_map(|l| match l.trim().get(..2)? {
        "it" => Some(Lang::It),
        "en" => Some(Lang::En),
        _ => None,
    });
    ours.next().unwrap_or(otherwise)
}

/// The cookies are compared as bytes: a neighbour under the same domain may set one that is not ASCII, and it must not hide ours.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut all = headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'));
    all.find_map(|c| {
        let value = c.trim_ascii().strip_prefix(name.as_bytes())?;
        let value = std::str::from_utf8(value.strip_prefix(b"=")?).ok()?;
        value
            .bytes()
            .all(|b| b.is_ascii_graphic())
            .then(|| value.to_owned())
    })
}

impl Visit {
    fn why(&self, d: &Denied) -> (StatusCode, String) {
        let w = &self.words;
        let (status, text) = match d {
            Denied::Wrong => (StatusCode::FORBIDDEN, w.t("Nome utente, password o codice errati. Riprova.", "Incorrect username, password or code. Try again.")),
            Denied::Wait(d) => {
                let minutes = d.as_secs().div_ceil(60);
                let text = if minutes <= 1 {
                    w.t("Troppi tentativi. Riprova tra un minuto.", "Too many attempts. Try again in a minute.").to_owned()
                } else {
                    format!("{} {minutes} {}", w.t("Troppi tentativi. Riprova tra", "Too many attempts. Try again in"), w.t("minuti.", "minutes."))
                };
                return (StatusCode::TOO_MANY_REQUESTS, text);
            }
            Denied::Busy => (StatusCode::SERVICE_UNAVAILABLE, w.t("Troppi accessi contemporanei. Riprova tra poco.", "Too many sign-ins at once. Try again shortly.")),
            Denied::OnlyHome => (StatusCode::FORBIDDEN, w.t("Accesso da Internet bloccato: troppi codici errati con la password corretta. Accedi una volta da casa per sbloccarlo. Se non sei stato tu, qualcuno conosce la tua password.", "Sign-in from the internet is blocked: too many incorrect codes with the correct password. Sign in once at home to unblock it. If this wasn't you, someone knows your password.")),
            Denied::OnlyShared => (StatusCode::FORBIDDEN, w.t(concat!("Il tuo account è connesso: da casa usa il pulsante «Accedi con ", login!(), "»."), concat!("Your account is connected: at home, use the button “Sign in with ", login!(), "”."))),
            Denied::SharedLost => (StatusCode::FORBIDDEN, w.t(concat!("Il tuo account accede con ", login!(), ", al momento non disponibile per un errore. Contatta un proprietario."), concat!("Your account signs in with ", login!(), ", which is unavailable because of an error. Contact an owner."))),
            Denied::OnlyPassword => (StatusCode::FORBIDDEN, w.t(concat!("Accesso con ", login!(), " bloccato: troppi codici errati. Accedi una volta con la password di ", files!(), " per sbloccarlo. Se non sei stato tu, qualcuno sta usando il tuo account ", login!(), "."), concat!("Sign-in with ", login!(), " is blocked: too many incorrect codes. Sign in once with your ", files!(), " password to unblock it. If this wasn't you, someone is using your ", login!(), " account."))),
            Denied::NotFresh => (StatusCode::FORBIDDEN, w.t(concat!(login!(), " non ha verificato di nuovo la tua identità. Esci anche da ", login!(), " e riprova."), concat!(login!(), " didn't verify your identity again. Sign out of ", login!(), " too and try again."))),
            Denied::OnlyLocal => (StatusCode::FORBIDDEN, w.t(concat!("Hai effettuato l'accesso con ", login!(), ". Per questa operazione esci e accedi con la password di ", files!(), "."), concat!("You signed in with ", login!(), ". For this action, sign out and sign in with your ", files!(), " password."))),
            Denied::NoRole => (StatusCode::FORBIDDEN, w.t(concat!("Il tuo account ", login!(), " non ha un ruolo per questa console. Contatta un amministratore di ", login!(), "."), concat!("Your ", login!(), " account has no role for this console. Contact a ", login!(), " administrator."))),
            Denied::NameTaken => (StatusCode::CONFLICT, w.t(concat!("Esiste già un utente con il tuo nome. Se sei tu, accedi con la password di ", files!(), ", poi connetti ", login!(), " in «Il mio account»."), concat!("A user with your name already exists. If that's you, sign in with your ", files!(), " password, then connect ", login!(), " in “My account”."))),
            Denied::Closed => (StatusCode::FORBIDDEN, w.t("Il tuo accesso è stato reimpostato. Usa il codice di reimpostazione o chiedilo a un proprietario.", "Your sign-in was reset. Use the reset code, or ask an owner for it.")),
            Denied::NewKey => (StatusCode::BAD_GATEWAY, w.t(concat!(login!(), " usa una nuova chiave di firma. Un proprietario deve prima verificarla, accedendo con la password di ", files!(), "."), concat!(login!(), " is using a new signing key. An owner has to verify it first, signed in with the ", files!(), " password."))),
            Denied::NotValid => (StatusCode::BAD_REQUEST, w.t("Tentativo scaduto. Ricomincia da qui.", "This attempt has expired. Start again here.")),
            Denied::Away => (StatusCode::BAD_GATEWAY, w.t(concat!(login!(), " non risponde. Se hai una password di ", files!(), ", puoi usarla."), concat!(login!(), " isn't responding. If you have a ", files!(), " password, you can use it."))),
            Denied::Refused(Refusal::NoPassword) => (StatusCode::CONFLICT, w.t(concat!("Serve prima una password di ", files!(), ". Un proprietario può crearla con un invito allo stesso nome."), concat!("A ", files!(), " password is required first. An owner can create one with an invitation for the same name."))),
            Denied::Refused(Refusal::Linked) => (StatusCode::CONFLICT, w.t("L'account è già connesso a un altro utente.", "This account is already connected to another user.")),
            Denied::NotForOneself => (StatusCode::FORBIDDEN, w.t("Per il tuo account serve un altro proprietario. Se non c'è, procedi dal server come indicato nel capitolo 5.8 della guida.", "For your own account, you need another owner. If there isn't one, do it on the server as shown in section 5.8 of the guide.")),
            Denied::NotAllowed => (StatusCode::FORBIDDEN, w.t("Solo un proprietario può farlo.", "Only an owner can do this.")),
            Denied::NoInvitation => (StatusCode::FORBIDDEN, w.t("Invito non valido: già usato, scaduto o codice errato. Controlla il codice o richiedi un nuovo invito.", "Invalid invitation: already used, expired, or incorrect code. Check the code or request a new invitation.")),
            Denied::NoKeys(NoKeys::Unreachable) => (StatusCode::BAD_GATEWAY, w.t(concat!("Impossibile raggiungere ", login!(), ". Controlla che sia attivo, che l'indirizzo nella configurazione sia corretto e che il firewall del server consenta la connessione. Nessuna modifica apportata."), concat!("Couldn't reach ", login!(), ". Check that it is on, that the address in the configuration is correct and that the server's firewall allows the connection. No changes were made."))),
            Denied::NoKeys(NoKeys::Certificate) => (StatusCode::BAD_GATEWAY, w.t(concat!("Il certificato presentato a quell'indirizzo non appartiene a ", login!(), ". Controlla l'indirizzo e la scadenza del certificato. Nessuna modifica apportata."), concat!("The certificate presented at that address doesn't belong to ", login!(), ". Check the address and the certificate's expiration. No changes were made."))),
            Denied::NoKeys(NoKeys::Answer) => (StatusCode::BAD_GATEWAY, w.t(concat!("Risposta di ", login!(), " non valida. Il motivo è nel log del server. Nessuna modifica apportata."), concat!("Invalid response from ", login!(), ". The reason is in the server log. No changes were made."))),
            Denied::NoKeys(NoKeys::Files) => (StatusCode::BAD_GATEWAY, w.t(concat!("Il file del client secret di ", login!(), " o quello dei certificati non è utilizzabile. Il motivo è nel log del server. Correggilo e riavvia la console."), concat!("The ", login!(), " client secret file or the certificates file can't be used. The reason is in the server log. Fix it and restart the console."))),
            Denied::NotProved => (StatusCode::FORBIDDEN, w.t("Password o codice di verifica errati. Ogni codice vale una sola volta: se l'hai appena usato, aspetta il prossimo.", "Incorrect password or verification code. Each code works once: if you just used it, wait for the next one.")),
            Denied::Easy => (StatusCode::BAD_REQUEST, w.t("Password troppo comune. Usa quattro o cinque parole casuali, senza il tuo nome, anni o parole comuni.", "This password is too common. Use four or five random words, without your name, years or common words.")),
            Denied::Differ => (StatusCode::BAD_REQUEST, w.t("Le due password non corrispondono.", "The two passwords don't match.")),
            Denied::Password => (StatusCode::BAD_REQUEST, w.t("La password deve contenere almeno 12 caratteri.", "The password must have at least 12 characters.")),
            Denied::Name => (StatusCode::BAD_REQUEST, w.t("Inserisci un nome. Per «Solo spazio personale» seleziona anche lo spazio.", "Enter a name. For “Personal space only” select the space too.")),
            Denied::Refused(Refusal::Taken) => (StatusCode::CONFLICT, w.t("Esiste già un utente o un invito con questo nome.", "A user or an invitation with this name already exists.")),
            Denied::Refused(Refusal::Unknown) => (StatusCode::NOT_FOUND, w.t("Utente non trovato.", "User not found.")),
            Denied::Refused(Refusal::LastOwner) => (StatusCode::CONFLICT, w.t("È l'unico proprietario. Assegna prima il ruolo a un altro utente.", "This is the only owner. Assign the role to another user first.")),
            Denied::Refused(Refusal::Full) => (StatusCode::CONFLICT, w.t("Numero massimo di utenti raggiunto.", "Maximum number of users reached.")),
            Denied::NotNoted => (StatusCode::INTERNAL_SERVER_ERROR, w.t("Operazione completata, ma non registrata nel registro attività. Il motivo è nel log del server.", "Done, but not recorded in the audit log. The reason is in the server log.")),
            Denied::Refused(Refusal::Disk(_)) | Denied::Failed => (StatusCode::INTERNAL_SERVER_ERROR, w.t("Impossibile salvare. Riprova. Se il problema persiste, controlla il log del server.", "Couldn't save. Try again. If the problem continues, check the server log.")),
        };
        (status, called(w, text))
    }

    /// What is wrong with the shared sign-in.
    fn trouble(&self, t: Trouble) -> String {
        let w = &self.words;
        let text = match t {
            Trouble::NewKey => w.t(concat!(login!(), " usa una chiave di firma non accettata, quindi nessuno può usarlo per accedere. Rileggi le chiavi e confrontale."), concat!(login!(), " is using a signing key that hasn't been accepted, so no one can sign in with it. Read the keys again and compare them.")),
            Trouble::Secret => w.t(concat!(login!(), " rifiuta questa console, quindi nessuno può usarlo per accedere. Di solito il client secret è errato. Controlla il suo file sul server."), concat!(login!(), " rejects this console, so no one can sign in with it. Usually the client secret is incorrect. Check its file on the server.")),
            Trouble::Files => w.t(concat!(login!(), " non disponibile: il file del client secret o quello dei certificati manca o non è leggibile. Il motivo è nel log del server. Correggilo e riavvia la console."), concat!(login!(), " is unavailable: the client secret file or the certificates file is missing or unreadable. The reason is in the server log. Fix it and restart the console.")),
            Trouble::Damaged => w.t(concat!(login!(), " non attivo. Impossibile leggere login.json, il file delle chiavi accettate. Chi accede solo con ", login!(), " non può entrare nella console. Il file non è stato modificato. Ripristina una copia valida e riavvia la console, oppure leggi e accetta di nuovo le chiavi."), concat!(login!(), " is off. Couldn't read login.json, the file with the accepted keys. Users who sign in only with ", login!(), " can't get into the console. The file wasn't changed. Restore a valid copy and restart the console, or read and accept the keys again.")),
            Trouble::Silent => w.t(concat!(login!(), " non ha risposto all'ultimo controllo. Se il problema persiste, le sessioni aperte in questo modo terminano dopo 15 minuti."), concat!(login!(), " didn't respond to the last check. If the problem continues, sessions opened that way end after 15 minutes.")),
        };
        called(w, text)
    }

    /// How the shared sign-in stands, in one sentence.
    fn state(&self, iam: &Iam) -> String {
        let w = &self.words;
        match (iam.connection(), iam.trouble()) {
            (_, Some(t @ (Trouble::Files | Trouble::Damaged))) => self.trouble(t),
            (None, _) => w.t("Non attivo", "Off").to_owned(),
            (Some(_), None) => w.t("Attivo", "On").to_owned(),
            (Some(_), Some(t)) => self.trouble(t),
        }
    }

    fn refused(&self, d: &Denied) -> Reply {
        let (status, text) = self.why(d);
        let w = &self.words;
        page(
            status,
            forms::message(
                w,
                w.t("Operazione non consentita", "Not allowed"),
                &text,
                Some(("/", w.t("Torna alla pagina iniziale", "Back to home page"))),
            ),
        )
    }

    /// Before anything else, for somebody whose password is probably known.
    fn known(&self, goal: &Goal) -> Reply {
        let w = &self.words;
        page(
            StatusCode::OK,
            forms::message(
                w,
                w.t("Password probabilmente compromessa", "Password may be compromised"),
                w.t("Da Internet sono stati provati molti codici errati con la tua password corretta. Se non sei stato tu, cambia la password in «Il mio account» appena sei a casa.", "Many incorrect codes were tried from the internet with your correct password. If it wasn't you, change the password in “My account” as soon as you're at home."),
                Some((goal.link(), w.t("Continua", "Continue"))),
            ),
        )
    }

    /// Who may come in is decided at home: whoever stole a session on the way cannot use it to stay, or to put
    /// the others out.
    fn only_home(&self) -> Reply {
        let w = &self.words;
        page(
            StatusCode::FORBIDDEN,
            forms::message(
                w,
                w.t("Accessibile solo da casa", "Available only at home"),
                w.t(
                    concat!(
                        "Gli utenti si gestiscono solo da casa o tramite ",
                        network!(),
                        ", non da Internet. Da qui puoi chiudere le sessioni di un utente."
                    ),
                    concat!(
                        "Users are managed only at home or through ",
                        network!(),
                        ", not from the internet. From here you can end a user's sessions."
                    ),
                ),
                Some(("/", w.t("Torna alla pagina iniziale", "Back to home page"))),
            ),
        )
    }

    fn past_only_home(&self) -> Reply {
        let w = &self.words;
        page(
            StatusCode::FORBIDDEN,
            forms::message(
                w,
                w.t("Accessibile solo da casa", "Available only at home"),
                w.t(
                    concat!(
                        "Puoi vedere le versioni precedenti dei tuoi file solo da casa o tramite ",
                        network!(),
                        ", non da Internet."
                    ),
                    concat!(
                        "You can see previous versions of your files only at home or through ",
                        network!(),
                        ", not from the internet."
                    ),
                ),
                Some(("/", w.t("Torna alla pagina iniziale", "Back to home page"))),
            ),
        )
    }

    fn record_only_home(&self) -> Reply {
        let w = &self.words;
        page(
            StatusCode::FORBIDDEN,
            forms::message(
                w,
                w.t("Accessibile solo da casa", "Available only at home"),
                w.t(
                    concat!(
                        "Puoi aprire questa pagina solo da casa o tramite ",
                        network!(),
                        ", non da Internet."
                    ),
                    concat!(
                        "You can open this page only at home or through ",
                        network!(),
                        ", not from the internet."
                    ),
                ),
                Some(("/", w.t("Torna alla pagina iniziale", "Back to home page"))),
            ),
        )
    }

    fn not_theirs(&self) -> Reply {
        let w = &self.words;
        page(
            StatusCode::NOT_FOUND,
            forms::message(
                w,
                w.t("Non trovato", "Not found"),
                w.t("Questo elemento non esiste o non è tuo. Gli snapshot più vecchi vengono eliminati nel tempo.", "This item doesn't exist or isn't yours. The oldest snapshots are deleted over time."),
                Some(("/past", w.t("Torna a tutti i giorni", "Back to all days"))),
            ),
        )
    }

    fn missing(&self) -> Reply {
        let w = &self.words;
        page(
            StatusCode::NOT_FOUND,
            forms::message(
                w,
                w.t("Pagina non trovata", "Page not found"),
                "",
                Some(("/", w.t("Torna alla pagina iniziale", "Back to home page"))),
            ),
        )
    }
}

/// A field, or nothing.
fn field<'a>(form: &'a Form, name: &str) -> &'a str {
    form.get(name).map_or("", String::as_str)
}

fn role_and_uid(form: &Form) -> Result<(Role, Option<u32>), Denied> {
    let role = pages::OFFERED
        .into_iter()
        .find(|r| forms::role_value(*r) == field(form, "role"))
        .ok_or(Denied::Name)?;
    // A number that somebody typed counts before the list.
    let typed = [field(form, "other").trim(), field(form, "uid").trim()];
    let uid = match typed.into_iter().find(|t| !t.is_empty()) {
        None => None,
        Some(text) => Some(text.parse().map_err(|_| Denied::Name)?),
    };
    Ok((role, uid))
}

/// The story of a folder. Without the counts, which can be too much work, there are still the days.
async fn story_of(
    versions: &Versions,
    share: &MyShare,
    at: &Way,
) -> Result<Story, versions::Trouble> {
    let trouble = match versions.story(share, at).await {
        // Only the code: a message could name a path.
        Err(versions::Trouble::Said(e)) => e.code,
        Err(versions::Trouble::NotThere) if at.is_top() => "not known there".to_owned(),
        // Also below the top: if the server is really away, the days are not there either.
        Err(versions::Trouble::Silent(e)) => e,
        other => return other,
    };
    tracing::debug!("how much changed is not known: {trouble}");
    let days = versions.days(share).await?;
    let moments = days.into_iter().rev().map(|d| nerofs_api::story::Moment {
        id: d.id,
        taken_at: d.taken_at,
        since: None,
    });
    Ok(Story {
        moments: moments.collect(),
        today: None,
        there_today: true,
    })
}

/// One page about old versions. Whose share it is, is asked again each time.
async fn past_page(
    versions: &Versions,
    past: Past<'_>,
    uid: u32,
    path: &str,
    asked: &Form,
) -> Result<Reply, versions::Trouble> {
    let ok = |html| Ok(page(StatusCode::OK, html));
    if path == "/past" {
        let mut all = Vec::new();
        for share in versions.shares(uid).await? {
            let story = if share.keeps_versions {
                Some(story_of(versions, &share, &Way::default()).await?)
            } else {
                None
            };
            // The rest of the page is worth showing without it.
            let gone = match versions.find(&share, "", None, LATELY).await {
                Ok(hits) => Some(hits),
                Err(t) => {
                    tracing::warn!("the deleted files are not known: {t:?}");
                    None
                }
            };
            all.push(past::Kept {
                share: share.name,
                story,
                gone,
            });
        }
        return ok(past.days(&all));
    }
    let share = versions.share(uid, field(asked, "share")).await?;
    if path == "/past/job" {
        let job = versions.job(&share, field(asked, "job")).await?;
        return ok(past.job(&share.name, &job, asked.contains_key("again")));
    }
    if path == "/past/find" {
        // Somebody may paste a whole path; the server looks for one name.
        let name = field(asked, "name").trim();
        let name = name.rsplit('/').next().unwrap_or_default().trim();
        let after = asked.get("after").map(String::as_str);
        let long = name.is_empty()
            || (name.chars().count() >= FIND_LEAST && name.len() <= FIND_MOST && name != "..");
        let hits = if long {
            Some(versions.find(&share, name, after, FOUND).await?)
        } else {
            None
        };
        let there = hits
            .iter()
            .flat_map(|h| &h.all)
            .any(|h| h.gone_at.is_none());
        let days = if there && share.keeps_versions {
            versions.days(&share).await?
        } else {
            Vec::new()
        };
        return ok(past.found(&past::Search {
            share: &share.name,
            name,
            hits: hits.as_ref(),
            day: days.first().map(|d| &*d.id),
        }));
    }
    if path == "/past/find/recover" {
        let job = versions.bring_back(&share, field(asked, "id")).await?;
        return Ok(go(&past::job_link(&share.name, &job.id)));
    }
    let at = Way::read(field(asked, "path")).ok_or(versions::Trouble::NotThere)?;
    let day = field(asked, "day");
    if path == "/past/story" {
        let story = story_of(versions, &share, &at).await?;
        let pick = Pick::read(asked);
        let picked = pick.day.as_ref();
        let picked = picked.map(|id| story.moments.iter().find(|m| m.id == *id));
        let compared = match picked.flatten() {
            Some(m) => Some((m, versions.compared(&share, &m.id, &at, &pick).await)),
            None => None,
        };
        let found = match &compared {
            None if picked.is_some() => Found::Lost,
            None => Found::Nothing,
            Some((m, Ok(found))) => Found::There(m, found),
            // The folder as it was can still be opened.
            Some((m, Err(t))) => Found::Untold(m, past.untold(t)),
        };
        return ok(past.story(&share.name, &at, &story, &pick, found));
    }
    match path {
        "/past/folder" => {
            let after = asked.get("after").map(String::as_str);
            let day = versions.day(&share, day).await?;
            let held = versions.folder(&share, &day.id, &at, after).await?;
            ok(past.folder(&share.name, &day, &at, &held, after.is_some()))
        }
        "/past/file" if !at.is_top() => {
            let day = versions.day(&share, day).await?;
            let all = versions.versions(&share, &at).await?;
            ok(past.file(&share.name, &day, &at, &all))
        }
        "/past/recover" => {
            let job = versions.recover(&share, day, &at).await?;
            Ok(go(&past::job_link(&share.name, &job.id)))
        }
        _ => Err(versions::Trouble::NotThere),
    }
}

/// Runs what hashes or waits for the disk where that is allowed.
async fn apart<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Denied> + Send + 'static,
) -> Result<T, Denied> {
    let done = tokio::task::spawn_blocking(f)
        .await
        .unwrap_or(Err(Denied::Failed));
    if let Err(Denied::Refused(Refusal::Disk(e))) = &done {
        tracing::error!("the state cannot be saved: {e}");
    }
    done
}

/// The door in front of the names of everybody's files.
enum Gate {
    Open,
    /// Now, with password and code.
    JustOpened,
    /// Closed, and what was wrong with what they typed.
    Shut(StatusCode, Option<String>),
}

impl Site {
    /// Puts the parts together.
    #[must_use]
    pub fn new(config: Config, door: Door, source: Source) -> Self {
        Self {
            versions: config.versions.clone().map(Versions::new),
            record: config.audit.clone().map(Record::new),
            config,
            door: Arc::new(door),
            source,
            iam: None,
            visitors: Counts::default(),
        }
    }

    /// Adds the shared sign-in. It counts only if an owner turned it on.
    #[must_use]
    pub fn with_login(mut self, iam: Iam) -> Self {
        // Nobody has a session yet.
        if iam.trouble() == Some(Trouble::Damaged) {
            self.door.sharing_lost(&iam.login.issuer);
        } else {
            drop(self.door.sharing(iam.connection().as_deref()));
        }
        for name in self.door.without_code() {
            tracing::info!("{name} signs in through the shared sign-in without a code");
        }
        self.iam = Some(Arc::new(iam));
        self
    }

    /// The server, as this page knows it.
    #[must_use]
    pub const fn source(&self) -> &Source {
        &self.source
    }

    fn server(&self) -> &str {
        self.source.server()
    }

    /// Answers one request.
    pub async fn answer<B>(&self, arrival: Arrival, request: Request<B>) -> Reply
    where
        B: Body<Data = Bytes> + Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let mut r = self.answered(arrival, request).await;
        if matches!(arrival, Arrival::Public) {
            r.headers_mut()
                .insert(header::STRICT_TRANSPORT_SECURITY, ONLY_TLS);
        }
        r
    }

    async fn answered<B>(&self, arrival: Arrival, request: Request<B>) -> Reply
    where
        B: Body<Data = Bytes> + Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (head, body) = request.into_parts();
        // A page of a stranger whose name points here must not be able to talk to us.
        let host = single(&head.headers, &header::HOST).filter(|h| match arrival {
            Arrival::Home(_) => self.config.hosts.contains(&bare(h)),
            Arrival::Public => {
                let public = self.config.public.as_ref();
                public.is_some_and(|p| h.eq_ignore_ascii_case(&p.host))
            }
        });
        let (Some(host), None) = (host, head.uri.authority()) else {
            return plain(
                StatusCode::MISDIRECTED_REQUEST,
                "This name is not in `hosts` of console.toml.\n",
            );
        };
        let from = match arrival {
            // Behind a tunnel to this port everybody would have the address of the tunnel, and the brake would
            // hold up all together.
            Arrival::Home(_) if head.headers.contains_key(&VISITOR) => None,
            Arrival::Home(ip) => Some(ip),
            Arrival::Public => single(&head.headers, &VISITOR).and_then(|ip| ip.parse().ok()),
        };
        let Some(from) = from else {
            tracing::warn!(
                "refused: {VISITOR} is missing, or a tunnel leads to `listen` instead of [public]"
            );
            return plain(
                StatusCode::FORBIDDEN,
                "A tunnel must lead to the socket of [public] in console.toml and say who visits.\n",
            );
        };
        let public = matches!(arrival, Arrival::Public);
        if public && single(&head.headers, &GATE).is_none_or(str::is_empty) {
            tracing::warn!(
                "refused: {GATE} is missing: Cloudflare Access does not guard this name"
            );
            return plain(
                StatusCode::FORBIDDEN,
                "This name must be guarded by Cloudflare Access.\n",
            );
        }
        // Until this request is answered.
        let _seat = if public {
            let Some(seat) = Seat::take(&self.visitors, from, [MAX_VISITOR; 2]) else {
                return plain(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many requests at once.\n",
                );
            };
            Some(seat)
        } else {
            None
        };
        let visit = Visit {
            words: Words {
                lang: language(&head.headers, self.config.language),
                zone: self.config.zone.clone(),
                theme: theme(&head.headers),
                login: self
                    .iam
                    .as_ref()
                    .map_or_else(|| names::LOGIN.to_owned(), |i| i.login.name.clone()),
            },
            host: host.to_owned(),
            moment: Moment {
                from,
                public,
                now: Timestamp::now().as_second(),
                tick: Instant::now(),
            },
            token: cookie(&head.headers, COOKIE),
            attempt: cookie(&head.headers, ATTEMPT),
        };
        let path = head.uri.path();
        if head.method == Method::GET {
            return match path.strip_prefix("/assets/") {
                Some(name) => asset(name).unwrap_or_else(|| visit.missing()),
                None => {
                    self.show(&visit, path, head.uri.query().unwrap_or_default())
                        .await
                }
            };
        }
        if head.method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "GET or POST.\n");
        }
        if !from_our_page(&head.headers, host) {
            return plain(
                StatusCode::FORBIDDEN,
                "This form does not come from this page.\n",
            );
        }
        let body = tokio::time::timeout(PATIENCE, Limited::new(body, MAX_FORM).collect()).await;
        let Ok(Ok(body)) = body else {
            return plain(
                StatusCode::BAD_REQUEST,
                "The form is too long or came too slowly.\n",
            );
        };
        let kind = head.headers.get(header::CONTENT_TYPE).is_some_and(|k| {
            k.as_bytes()
                .starts_with(b"application/x-www-form-urlencoded")
        });
        let form = std::str::from_utf8(&body.to_bytes())
            .ok()
            .filter(|_| kind)
            .and_then(fields);
        match form {
            Some(form) => self.act(&visit, path, form).await,
            None => plain(StatusCode::BAD_REQUEST, "This is not a form.\n"),
        }
    }

    async fn who(&self, v: &Visit, active: bool) -> Option<Who> {
        let (door, token, m) = (Arc::clone(&self.door), v.token.clone()?, v.moment);
        if let Some(iam) = &self.iam {
            iam.still_welcome(&door, &token, &m).await;
        }
        apart(move || Ok(door.who(&token, active, &m)))
            .await
            .ok()
            .flatten()
    }

    /// The shared sign-in, if it is on and this is the door for it. The public door has none: it decides by itself.
    fn shared(&self, v: &Visit) -> Option<&Arc<Iam>> {
        let iam = self.iam.as_ref().filter(|_| !v.moment.public)?;
        iam.connection().map(|_| iam)
    }

    /// The sign-in page, saying why somebody did not come in.
    fn back(&self, v: &Visit, d: &Denied, goal: &Goal) -> Reply {
        let (status, text) = v.why(d);
        with_attempt(page(status, self.sign_in(v, goal, Some(&text))), None)
    }

    /// Whether the browser asked for the page at the address to which it will come back: cookies do not go from
    /// one name to another.
    fn at_page(v: &Visit, iam: &Iam) -> bool {
        iam.login.page.strip_prefix("https://").is_some_and(|p| {
            let host = v.host.to_ascii_lowercase();
            host == p
                || host.strip_suffix(":443").unwrap_or(&host) == p.strip_suffix(":443").unwrap_or(p)
        })
    }

    /// Where the browser goes for a new attempt, and the token that binds it.
    fn set_out(iam: &Iam, purpose: Purpose, m: &Moment) -> Result<(String, String), Denied> {
        let c = iam.connection().ok_or(Denied::Away)?;
        let secrets = Secrets::new()?;
        let again = match &purpose {
            Purpose::SignIn { again, .. } => *again,
            Purpose::Connect { .. } => true,
        };
        let to = secrets.address(&c, &iam.login.back(), again);
        let token = iam.remember(Attempt::Away(purpose, secrets), m.from)?;
        Ok((to, token))
    }

    fn start(&self, v: &Visit, goal: &Goal) -> Reply {
        let Some(iam) = self.shared(v) else {
            return go(&goal.through("/sign-in"));
        };
        if !Self::at_page(v, iam) {
            return go(&format!(
                "{}{}",
                iam.login.page,
                goal.through("/oidc/start")
            ));
        }
        let purpose = Purpose::SignIn {
            goal: goal.clone(),
            began: v.moment.now,
            again: false,
        };
        match Self::set_out(iam, purpose, &v.moment) {
            Ok((to, token)) => with_attempt(go(&to), Some(&token)),
            Err(d) => self.back(v, &d, goal),
        }
    }

    /// The browser comes back from the shared sign-in.
    async fn returned(&self, v: &Visit, query: &str) -> Reply {
        let Some(iam) = self.shared(v) else {
            return go("/sign-in");
        };
        // Whatever comes now, this attempt is over.
        let attempt = v.attempt.as_deref().and_then(|t| iam.recall(t));
        let Some(Attempt::Away(purpose, secrets)) = attempt else {
            return self.back(v, &Denied::NotValid, &Goal::default());
        };
        let goal = match &purpose {
            Purpose::SignIn { goal, .. } => goal.clone(),
            Purpose::Connect { .. } => Goal::default(),
        };
        let Some(q) = fields(query) else {
            return self.back(v, &Denied::NotValid, &goal);
        };
        let state = field(&q, "state").as_bytes();
        let same =
            aws_lc_rs::constant_time::verify_slices_are_equal(state, secrets.state.as_bytes());
        let theirs = q.get("iss").is_none_or(|i| *i == iam.login.issuer);
        if same.is_err() || !theirs || q.contains_key("error") || field(&q, "code").is_empty() {
            return self.back(v, &Denied::NotValid, &goal);
        }
        let asked = Instant::now();
        let came = match iam.exchange(field(&q, "code"), &secrets).await {
            Ok(came) => came,
            Err(Refused::Over) => return self.back(v, &Denied::NotValid, &goal),
            Err(Refused::Away) => return self.back(v, &Denied::Away, &goal),
            Err(Refused::Bad(reason)) => {
                let (door, m) = (Arc::clone(&self.door), v.moment);
                let noted = move || {
                    door.refused(reason, &m);
                    Ok(())
                };
                let _ = apart(noted).await;
                return self.back(
                    v,
                    &if reason == Reason::NewKey {
                        Denied::NewKey
                    } else {
                        Denied::NotValid
                    },
                    &goal,
                );
            }
        };
        let refresh = came.refresh.clone();
        match self
            .decide(v, iam, purpose, came, secrets.nonce, asked)
            .await
        {
            Ok(r) => r,
            Err(d) => {
                iam.forget(refresh);
                self.back(v, &d, &goal)
            }
        }
    }

    async fn decide(
        &self,
        v: &Visit,
        iam: &Arc<Iam>,
        purpose: Purpose,
        came: iam::Came,
        nonce: String,
        good: Instant,
    ) -> Result<Reply, Denied> {
        let (w, m, door) = (&v.words, v.moment, Arc::clone(&self.door));
        let iam::Came {
            claims,
            mark,
            refresh,
        } = came;
        let link = Link {
            issuer: iam.login.issuer.clone(),
            sub: claims.sub.clone(),
        };
        let (theirs, issuer, accepted) = (claims.clone(), link.issuer.clone(), mark.clone());
        let stay = Iam::stay(
            link.clone(),
            mark.clone(),
            nonce.clone(),
            refresh.clone(),
            good,
        );
        match purpose {
            Purpose::SignIn { goal, began, again } => {
                let arrived = apart(move || door.arrive(&theirs, &issuer, &accepted, &m)).await?;
                let html = forms::onward(w, goal.link(), w.t("Accesso eseguito", "Signed in"));
                let name = match arrived {
                    Arrived::In(name) => {
                        return self.begin(v, name, stay, Besides::Nothing, html).await;
                    }
                    Arrived::Code(name) => name,
                };
                let (door, of, now) = (Arc::clone(&self.door), link.clone(), mark.clone());
                if apart(move || Ok(door.needs_no_code(&of, &now))).await? {
                    let fresh = if again {
                        claims.fresh(began)
                    } else {
                        claims.recent(began)
                    };
                    if fresh {
                        return self.begin(v, name, stay, Besides::Fresh, html).await;
                    }
                    // An open browser is not enough: once more, and then the code.
                    if !again {
                        let purpose = Purpose::SignIn {
                            goal,
                            began: m.now,
                            again: true,
                        };
                        let (to, token) = Self::set_out(iam, purpose, &m)?;
                        iam.forget(refresh);
                        return Ok(with_attempt(go(&to), Some(&token)));
                    }
                }
                let html = forms::owner_code(w, self.server(), &iam.login.name, &goal, None);
                let attempt = Attempt::Code {
                    link,
                    mark,
                    nonce,
                    refresh,
                    good,
                    left: CODES,
                    goal,
                };
                let token = iam.remember(attempt, m.from)?;
                Ok(with_attempt(page(StatusCode::OK, html), Some(&token)))
            }
            Purpose::Connect { token, asked } => {
                if !claims.fresh(asked) {
                    return Err(Denied::NotFresh);
                }
                let done = apart(move || {
                    let ended = door.connect(&token, &theirs, &issuer, &accepted, &m)?;
                    Ok(ended.then(|| door.name_of(&link)).flatten())
                });
                let name = done.await?;
                let html = forms::connected(w, &iam.login.name, &claims.name);
                if let Some(name) = name {
                    return self.begin(v, name, stay, Besides::Nothing, html).await;
                }
                iam.forget(refresh);
                Ok(with_attempt(page(StatusCode::OK, html), None))
            }
        }
    }

    /// Begins a session of the shared sign-in, and shows `html`.
    async fn begin(
        &self,
        v: &Visit,
        name: String,
        stay: crate::auth::Stay,
        besides: Besides,
        html: Html,
    ) -> Result<Reply, Denied> {
        let (m, door) = (v.moment, Arc::clone(&self.door));
        let token = apart(move || door.begin_shared(&name, stay, besides, &m)).await?;
        let r = with_attempt(page(StatusCode::OK, html), None);
        Ok(with_cookie(r, Some(&token)))
    }

    /// The code of the app from an owner whom the shared sign-in sent.
    async fn owner_code(&self, v: &Visit, form: &Form) -> Reply {
        let Some(iam) = self.shared(v) else {
            return go("/sign-in");
        };
        let attempt = v.attempt.as_deref().and_then(|t| iam.recall(t));
        let Some(Attempt::Code {
            link,
            mark,
            nonce,
            refresh,
            good,
            left,
            goal,
        }) = attempt
        else {
            return self.back(v, &Denied::NotValid, &Goal::default());
        };
        let (door, m, of) = (Arc::clone(&self.door), v.moment, link.clone());
        let code = field(form, "code").to_owned();
        let d = match apart(move || door.owner_code(&of, &code, &m)).await {
            Ok(name) => {
                let stay = Iam::stay(link, mark, nonce, refresh.clone(), good);
                let w = &v.words;
                let html = forms::onward(w, goal.link(), w.t("Accesso eseguito", "Signed in"));
                match self.begin(v, name, stay, Besides::Code, html).await {
                    Ok(r) => return r,
                    Err(d) => {
                        iam.forget(refresh);
                        return self.back(v, &d, &goal);
                    }
                }
            }
            Err(d) => d,
        };
        if left > 1 && matches!(d, Denied::Wrong) {
            let again = Attempt::Code {
                link,
                mark,
                nonce,
                refresh: refresh.clone(),
                good,
                left: left - 1,
                goal: goal.clone(),
            };
            if let Ok(token) = iam.remember(again, m.from) {
                let w = &v.words;
                let text = w.t(
                    "Codice di verifica errato. Usa quello mostrato ora nell'app.",
                    "Incorrect verification code. Use the one the app shows now.",
                );
                let html = forms::owner_code(w, self.server(), &iam.login.name, &goal, Some(text));
                return with_attempt(page(StatusCode::FORBIDDEN, html), Some(&token));
            }
        }
        iam.forget(refresh);
        self.back(v, &d, &goal)
    }

    /// One's own page.
    fn mine(
        &self,
        v: &Visit,
        who: &Who,
        path: &str,
        status: StatusCode,
        trouble: Option<&str>,
    ) -> Reply {
        let me = Me {
            name: who.name.clone(),
            role: who.role,
            weak: who.weak.is_some(),
        };
        let came = self.door.came_without_code(who);
        let mine = forms::Mine {
            shared: self.shared(v).map(|iam| iam.login.name.as_str()),
            keys: self
                .iam
                .as_ref()
                .filter(|_| who.linked && !v.moment.public)
                .and_then(|iam| oidc::origin(&iam.login.issuer)),
            linked: who.linked,
            password: who.password,
            local: !who.shared,
            home: !v.moment.public,
            changing: path == "/me/password",
            no_code: who.no_code,
            came: &came,
            now: v.moment.now,
        };
        page(
            status,
            forms::account(&v.words, &me, self.server(), &mine, trouble),
        )
    }

    /// Connects one's own account with the shared sign-in: first password and code, then the way there.
    async fn connect(&self, v: &Visit, who: &Who, form: &Form) -> Reply {
        let Some(iam) = self.shared(v) else {
            return v.missing();
        };
        let w = &v.words;
        if !Self::at_page(v, iam) {
            let text = format!(
                "{} {}/me",
                w.t(
                    "Per connetterti apri questa pagina al suo indirizzo:",
                    "To connect, open this page at its own address:"
                ),
                iam.login.page
            );
            return self.mine(v, who, "/me", StatusCode::CONFLICT, Some(&text));
        }
        let done = if who.shared || who.linked {
            Err(Denied::Refused(Refusal::Linked))
        } else {
            self.prove(v, who, form).await
        };
        let set_out = done.and_then(|()| {
            let token = v.token.clone().ok_or(Denied::NotValid)?;
            let asked = v.moment.now;
            Self::set_out(iam, Purpose::Connect { token, asked }, &v.moment)
        });
        match set_out {
            // Not a redirect: our forms may not lead to another place.
            Ok((to, token)) => with_attempt(
                page(StatusCode::OK, forms::onward(w, &to, &iam.login.name)),
                Some(&token),
            ),
            Err(d) => {
                let (status, text) = v.why(&d);
                self.mine(v, who, "/me", status, Some(&text))
            }
        }
    }

    /// Everything that has to be right before the role of `name` changes, or before they go.
    async fn ready(
        &self,
        v: &Visit,
        who: &Who,
        name: &str,
        role: Option<Role>,
        form: &Form,
    ) -> Result<(), Denied> {
        let (door, by, name) = (Arc::clone(&self.door), who.clone(), name.to_owned());
        apart(move || door.may_change(&by, &name, role)).await?;
        self.prove(v, who, form).await
    }

    async fn prove(&self, v: &Visit, who: &Who, form: &Form) -> Result<(), Denied> {
        let (door, m, by) = (Arc::clone(&self.door), v.moment, who.clone());
        let (password, code) = (
            field(form, "password").to_owned(),
            field(form, "code").to_owned(),
        );
        apart(move || door.prove(&by, &password, &code, &m)).await
    }

    async fn change_password(&self, v: &Visit, who: &Who, form: &Form) -> Reply {
        let (door, m, by) = (Arc::clone(&self.door), v.moment, who.clone());
        let token = v.token.clone().unwrap_or_default();
        let all = ["password", "code", "new", "again"].map(|name| field(form, name).to_owned());
        let done = apart(move || {
            let [old, code, new, again] = all.each_ref().map(String::as_str);
            if new != again {
                return Err(Denied::Differ);
            }
            door.change_password(&by, &token, [old, code, new], &m)
        });
        let w = &v.words;
        match done.await {
            Ok(ended) => {
                self.give_back(ended);
                page(
                    StatusCode::OK,
                    forms::message(
                        w,
                        w.t("Password modificata", "Password changed"),
                        w.t(
                            "Le altre sessioni sono state disconnesse.",
                            "Your other sessions were signed out.",
                        ),
                        Some(("/", w.t("Torna alla pagina iniziale", "Back to home page"))),
                    ),
                )
            }
            Err(d) => {
                let (status, text) = v.why(&d);
                self.mine(v, who, "/me/password", status, Some(&text))
            }
        }
    }

    async fn disconnect(&self, v: &Visit, who: &Who, form: &Form) -> Reply {
        let done = if who.shared {
            Err(Denied::OnlyLocal)
        } else {
            match self.prove(v, who, form).await {
                Ok(()) => {
                    let (door, m, by) = (Arc::clone(&self.door), v.moment, who.clone());
                    apart(move || door.disconnect(&by, &m)).await
                }
                Err(d) => Err(d),
            }
        };
        match done {
            Ok(ended) => {
                self.give_back(ended);
                go("/me")
            }
            Err(d) => {
                let (status, text) = v.why(&d);
                self.mine(v, who, "/me", status, Some(&text))
            }
        }
    }

    /// The settings of the shared sign-in.
    fn settings(&self, v: &Visit, iam: &Iam, who: &Who, found: bool, d: Option<&Denied>) -> Reply {
        let (w, on) = (&v.words, iam.connection());
        let found = found.then(|| iam.found()).flatten();
        let me = Me {
            name: who.name.clone(),
            role: who.role,
            weak: who.weak.is_some(),
        };
        let (status, text) = d.map_or((StatusCode::OK, None), |d| {
            let (status, text) = v.why(d);
            (status, Some(text))
        });
        let wrong = iam
            .trouble()
            .filter(|t| on.is_some() || matches!(t, Trouble::Files | Trouble::Damaged));
        let damaged = wrong == Some(Trouble::Damaged);
        let wrong = wrong.map(|t| v.trouble(t));
        let shown = forms::Shared {
            name: &iam.login.name,
            on: on.as_deref(),
            found: found.as_ref(),
            trouble: wrong.as_deref(),
            damaged,
        };
        page(
            status,
            forms::shared(w, &me, self.server(), v.moment.now, &shown, text.as_deref()),
        )
    }

    /// Changes the settings of the shared sign-in. For an owner who came in with a password here.
    async fn set_shared(&self, v: &Visit, who: &Who, path: &str, form: &Form) -> Reply {
        let Some(iam) = &self.iam else {
            return v.missing();
        };
        if who.role != Role::Owner {
            return v.refused(&Denied::NotAllowed);
        }
        if who.shared {
            return v.refused(&Denied::OnlyLocal);
        }
        if path == "/people/shared/look" {
            return match iam.look().await {
                Ok(_) => self.settings(v, iam, who, true, None),
                Err(why) => self.settings(v, iam, who, false, Some(&Denied::NoKeys(why))),
            };
        }
        let on = path == "/people/shared/on";
        let mark = field(form, "mark").to_owned();
        if on && (field(form, "same") != "yes" || !iam.shown(&mark)) {
            return self.settings(v, iam, who, true, Some(&Denied::NotValid));
        }
        let passwords = field(form, "passwords") == "yes";
        let before = iam.connection();
        let done = match self.prove(v, who, form).await {
            Ok(()) => {
                let (iam, door, m, by) = (
                    Arc::clone(iam),
                    Arc::clone(&self.door),
                    v.moment,
                    who.clone(),
                );
                apart(move || {
                    door.may_turn(&by)?;
                    let changed = if on {
                        iam.accept(&mark, passwords, &by.name, &m)
                    } else {
                        iam.turn_off().map(|()| true)
                    };
                    if !changed.map_err(Refusal::Disk)? {
                        return Err(Denied::NotValid);
                    }
                    let ended = door.sharing(iam.connection().as_deref());
                    let noted = door.turned(&by, on, &m).inspect_err(|e| {
                        let (name, how) = (&by.name, if on { "on" } else { "off" });
                        tracing::error!(
                            "not in the log: {name} turned the shared sign-in {how}: {e:?}"
                        );
                    });
                    Ok((ended, noted.is_ok()))
                })
                .await
            }
            Err(d) => Err(d),
        };
        match done {
            Ok((ended, noted)) => {
                self.give_back_to(before, ended);
                if noted {
                    go("/people/shared")
                } else {
                    self.settings(v, iam, who, false, Some(&Denied::NotNoted))
                }
            }
            Err(d) => self.settings(v, iam, who, on, Some(&d)),
        }
    }

    /// From the internet it says nothing about how to begin.
    fn sign_in(&self, v: &Visit, goal: &Goal, trouble: Option<&str>) -> Html {
        // A cookie that is worth nothing any more. Whoever signs out has none.
        let had = v.token.as_deref().filter(|t| !t.is_empty());
        let entry = Entry {
            // Nor the name of the machine.
            server: if v.moment.public { "" } else { self.server() },
            new: !v.moment.public && self.door.is_new(),
            shared: self.shared(v).map(|iam| iam.login.name.as_str()),
            over: had.is_some_and(|t| self.door.who(t, false, &v.moment).is_none()),
            goal,
        };
        forms::sign_in(&v.words, &entry, trouble)
    }

    async fn show(&self, v: &Visit, path: &str, query: &str) -> Reply {
        let w = &v.words;
        // What a page before the sign-in was told to lead to.
        let to = || Goal::read(field(&fields(query).unwrap_or_default(), "to"));
        match path {
            "/welcome" | "/people/invite" | "/people/shared" | "/oidc/start" | "/oidc/callback"
                if v.moment.public =>
            {
                return v.only_home();
            }
            "/oidc/start" => return self.start(v, &to()),
            "/oidc/callback" => return self.returned(v, query).await,
            "/sign-in" => {
                let lost = w.t(
                    "Operazione non eseguita: la sessione è scaduta. Accedi e riprova.",
                    "Not done: your session expired. Sign in and try again.",
                );
                let trouble = (query == NOT_DONE).then_some(lost);
                return page(StatusCode::OK, self.sign_in(v, &to(), trouble));
            }
            "/welcome" => {
                return page(
                    StatusCode::OK,
                    forms::welcome(w, self.server(), &to(), None),
                );
            }
            _ => {}
        }
        // `look`: the script loads the page again (console.js). The page of a recovery does that by itself.
        let active = !matches!(path, "/pulse" | "/past/job") && query != "look";
        let Some(who) = self.who(v, active).await else {
            return if path == "/pulse" {
                plain(StatusCode::FORBIDDEN, "")
            } else {
                go(&Goal::of(path, query)
                    .unwrap_or_default()
                    .through("/sign-in"))
            };
        };
        let me = Me {
            name: who.name.clone(),
            role: who.role,
            weak: who.weak.is_some(),
        };
        let seen = |all: bool| who.role != Role::Person || !all;
        // Nothing begins with a link.
        if matches!(
            path,
            "/past" | "/past/find" | "/past/folder" | "/past/file" | "/past/job" | "/past/story"
        ) {
            return self.past(v, &who, &me, path, fields(query)).await;
        }
        match path {
            "/record" => {
                let q = Question::read(&fields(query).unwrap_or_default());
                self.record(v, &who, &me, q, None).await
            }
            "/permissions" => {
                let to = Place::read(&fields(query).unwrap_or_default());
                self.permissions(v, &who, &me, to, None).await
            }
            "/story" => {
                let asked = fields(query).unwrap_or_default();
                let to = (Place::read(&asked), Pick::read(&asked));
                self.story(v, &who, &me, to, None).await
            }
            "/me" => self.mine(v, &who, path, StatusCode::OK, None),
            "/people/shared" if who.role == Role::Owner => match &self.iam {
                Some(iam) => self.settings(v, iam, &who, false, None),
                None => v.missing(),
            },
            "/people/invite" if who.role == Role::Owner => page(
                StatusCode::OK,
                forms::invite(
                    w,
                    &me,
                    self.server(),
                    &self.spaces("", Typed::default()).await,
                    None,
                ),
            ),
            "/person" if who.role == Role::Owner => {
                let name = fields(query)
                    .and_then(|mut f| f.remove("name"))
                    .unwrap_or_default();
                self.person(v, &who, &me, &name, StatusCode::OK, None).await
            }
            "/people" if who.role == Role::Owner => {
                let (door, moment, by) = (Arc::clone(&self.door), v.moment, who.clone());
                match apart(move || door.people(&by, &moment)).await {
                    Ok(p) => {
                        let iam = self.iam.as_deref().filter(|_| !v.moment.public);
                        let state = iam.map(|iam| v.state(iam));
                        let shared = state.as_deref().map(|s| (w.login.as_str(), s));
                        let (server, now) = (self.server(), v.moment.now);
                        page(
                            StatusCode::OK,
                            pages::people(w, &me, server, now, &p, shared),
                        )
                    }
                    Err(d) => v.refused(&d),
                }
            }
            "/people" | "/people/invite" | "/people/shared" | "/person" => {
                v.refused(&Denied::NotAllowed)
            }
            "/" | "/space" | "/shares" | "/copies" | "/pulse" => {
                let files = self.files(v);
                let view = self.source.view().await;
                if path == "/pulse" {
                    return pulse(view.ok().map(|v| {
                        if seen(true) {
                            news(&v)
                        } else {
                            // Not a word about others, not even that something changed.
                            pages::own(w, &me, &v, who.uid, &files).into_string()
                        }
                    }));
                }
                let view = match view {
                    Ok(view) => view,
                    Err(e) => {
                        tracing::warn!("no answer from the server: {e}");
                        return page(
                            StatusCode::BAD_GATEWAY,
                            pages::silent(w, &me, self.server()),
                        );
                    }
                };
                if !seen(true) {
                    // Only ever their own numbers, whatever they ask for.
                    return if path == "/" {
                        page(StatusCode::OK, pages::own(w, &me, &view, who.uid, &files))
                    } else {
                        v.refused(&Denied::NotAllowed)
                    };
                }
                let view = self.with_names(&who, &view);
                let html = match path {
                    "/" => pages::today(
                        w,
                        &me,
                        &view,
                        &self.door.aside(),
                        !v.moment.public,
                        self.door.last_without_code(&who).as_ref(),
                    ),
                    "/space" => pages::space(w, &me, &view),
                    "/shares" => pages::shares(w, &me, &view),
                    _ => crate::backups::page(w, &me, &view),
                };
                page(StatusCode::OK, html)
            }
            _ => v.missing(),
        }
    }

    /// The spaces to choose from in a form about `name`, and for whom they were chosen already.
    async fn spaces(&self, name: &str, mut typed: Typed) -> Typed {
        (typed.known, typed.closed) = self.source.known().await;
        typed.chosen = self.door.chosen(name);
        for (uid, whose) in &typed.chosen {
            let n = typed.known.entry(*uid).or_default();
            if n.is_empty() || *n == uid.to_string() {
                n.clone_from(whose);
            }
        }
        typed
    }

    /// Who has an account here has a name, also if the configuration has none for their number. For owners only:
    /// nobody else sees who has an account.
    fn with_names<'a>(&self, who: &Who, view: &'a View) -> Cow<'a, View> {
        if who.role != Role::Owner {
            return Cow::Borrowed(view);
        }
        let mut view = view.clone();
        let names = self.door.chosen("");
        let name = |uid: u32, n: &mut String| {
            if let Some(whose) = names.get(&uid).filter(|_| *n == uid.to_string()) {
                n.clone_from(whose);
            }
        };
        for p in view
            .datasets
            .iter_mut()
            .flat_map(|d| d.people.iter_mut().flatten())
        {
            name(p.uid, &mut p.name);
        }
        let zones = view.shares.iter_mut().flat_map(|s| &mut s.from);
        for n in zones.flat_map(|z| z.people.iter_mut().flatten()) {
            if let Ok(uid) = n.parse() {
                name(uid, n);
            }
        }
        Cow::Owned(view)
    }

    async fn person(
        &self,
        v: &Visit,
        who: &Who,
        me: &Me,
        name: &str,
        status: StatusCode,
        wrong: Option<(&str, Option<Typed>)>,
    ) -> Reply {
        let (door, moment, by) = (Arc::clone(&self.door), v.moment, who.clone());
        let people = match apart(move || door.people(&by, &moment)).await {
            Ok(p) => p,
            Err(d) => return v.refused(&d),
        };
        match people.accounts.iter().find(|a| a.name == name) {
            Some(a) => {
                // What was chosen stays chosen if only the code was wrong.
                let (text, typed) = wrong.map_or((None, None), |(text, typed)| (Some(text), typed));
                let typed = typed.unwrap_or_else(|| Typed {
                    role: a.role,
                    uid: a.uid,
                    ..Typed::default()
                });
                let typed = self.spaces(&a.name, typed).await;
                let (server, now) = (self.server(), v.moment.now);
                page(
                    status,
                    forms::person(&v.words, me, server, a, &typed, now, text),
                )
            }
            None => v.refused(&Denied::Refused(Refusal::Unknown)),
        }
    }

    fn files(&self, v: &Visit) -> Files<'_> {
        Files {
            address: self.config.files.as_deref(),
            deleted_days: self.config.deleted_days,
            past: self.versions.is_some(),
            home: !v.moment.public,
        }
    }

    /// Old versions, for a person and their own files. Nobody else is asked for here: not an owner either, who has
    /// the command on the server, and nobody from the internet.
    async fn past(&self, v: &Visit, who: &Who, me: &Me, path: &str, asked: Option<Form>) -> Reply {
        if v.moment.public {
            return v.past_only_home();
        }
        let (Role::Person, Some(uid)) = (who.role, who.uid) else {
            return v.missing();
        };
        let past = Past {
            w: &v.words,
            me,
            server: self.server(),
            now: v.moment.now,
            files: self.files(v),
        };
        let Some(versions) = &self.versions else {
            // Without earlier versions there is still the bin of the SMB server.
            return match past.files.bin(&v.words, false) {
                Some(_) if path == "/past" => page(StatusCode::OK, past.days(&[])),
                _ => v.missing(),
            };
        };
        let answer = match asked {
            Some(asked) => past_page(versions, past, uid, path, &asked).await,
            None => Err(versions::Trouble::NotThere),
        };
        // After the server's yes: it allows a few in an hour, so nobody can fill the log with this.
        if matches!(path, "/past/recover" | "/past/find/recover") && answer.is_ok() {
            let (door, name, m) = (Arc::clone(&self.door), who.name.clone(), v.moment);
            // It has begun by now, so the person sees it even if the log cannot take it.
            if apart(move || door.brings_back(&name, &m)).await.is_err() {
                tracing::error!("not in the log: {} brings back a file of theirs", who.name);
            }
        }
        answer.unwrap_or_else(|t| match t {
            versions::Trouble::NotThere => v.not_theirs(),
            versions::Trouble::Said(e) => page(StatusCode::CONFLICT, past.refused(&e)),
            versions::Trouble::Silent(e) => {
                tracing::warn!("no answer about old versions: {e}");
                let silent = pages::silent(&v.words, me, self.server());
                page(StatusCode::BAD_GATEWAY, silent)
            }
        })
    }

    /// The door in front of names of everybody's files. `form`: password and code, to open it.
    async fn behind(&self, v: &Visit, who: &Who, form: Option<&Form>) -> Gate {
        let (door, by, m) = (Arc::clone(&self.door), who.clone(), v.moment);
        let token = v.token.clone().unwrap_or_default();
        let Some(form) = form else {
            let open = apart(move || Ok(door.reads_record(&by, &token, &m))).await;
            return if matches!(open, Ok(true)) {
                Gate::Open
            } else {
                Gate::Shut(StatusCode::OK, None)
            };
        };
        let typed = ["password", "code"].map(|name| field(form, name).to_owned());
        let opened = apart(move || {
            let [password, code] = typed.each_ref().map(String::as_str);
            door.open_record(&by, &token, [password, code], &m)
        });
        match opened.await {
            Ok(()) => Gate::JustOpened,
            Err(d) => {
                let (status, text) = v.why(&d);
                Gate::Shut(status, Some(text))
            }
        }
    }

    /// The shares below the top of these datasets, by name.
    async fn starts(&self, datasets: &[String]) -> Vec<(String, Place)> {
        // Without an answer one can still type a path.
        let view = self.source.view().await.ok();
        let shares = view.iter().flat_map(|v| &v.shares);
        shares
            .filter(|s| datasets.contains(&s.dataset))
            .map(|s| (s.name.clone(), Place::typed(&s.dataset, &s.path)))
            .filter(|(_, place)| !place.at.is_top())
            .collect()
    }

    /// Who may open a folder, for owners at home, behind the same door as the record.
    async fn permissions(
        &self,
        v: &Visit,
        who: &Who,
        me: &Me,
        mut to: Place,
        form: Option<&Form>,
    ) -> Reply {
        if who.role != Role::Owner {
            return v.refused(&Denied::NotAllowed);
        }
        if v.moment.public {
            return v.record_only_home();
        }
        let known = self.spaces("", Typed::default()).await.known;
        let mut view = permissions::View {
            w: &v.words,
            me,
            server: self.server(),
            known: &known,
            datasets: &[],
            starts: &[],
        };
        let Some(record) = &self.record else {
            return page(StatusCode::OK, view.off());
        };
        match self.behind(v, who, form).await {
            Gate::Open => {}
            Gate::JustOpened => return go(&to.link()),
            Gate::Shut(status, why) => return page(status, view.locked(&to, why.as_deref())),
        }
        // The server answers only where it writes down that somebody looked.
        let recorded = record.datasets().await;
        let datasets = recorded.as_ref().map(Vec::as_slice).unwrap_or_default();
        let datasets: Vec<String> = datasets.iter().map(|d| d.name.clone()).collect();
        view.datasets = &datasets;
        let starts = self.starts(&datasets).await;
        view.starts = &starts;
        let answer = async {
            recorded?;
            let Some(first) = datasets.first() else {
                return Ok(view.off());
            };
            if !datasets.contains(&to.dataset) {
                to.dataset.clone_from(first);
            }
            let users = known.keys().copied().filter(|uid| *uid != 0);
            let found = record.permissions(&to.dataset, &to.at, users, &who.name);
            Ok(view.answer(&to, &found.await?))
        };
        match answer.await {
            Ok(html) => page(StatusCode::OK, html),
            Err(versions::Trouble::Said(e)) => {
                let status = if e.code == "no_such_path" {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::CONFLICT
                };
                page(status, view.refused(&to, &e))
            }
            Err(t) => {
                tracing::warn!("no answer about permissions: {t:?}");
                let silent = pages::silent(&v.words, me, self.server());
                page(StatusCode::BAD_GATEWAY, silent)
            }
        }
    }

    /// The story of a folder, for owners at home, behind the same door as the record.
    async fn story(
        &self,
        v: &Visit,
        who: &Who,
        me: &Me,
        (mut to, pick): (Place, Pick),
        form: Option<&Form>,
    ) -> Reply {
        if who.role != Role::Owner {
            return v.refused(&Denied::NotAllowed);
        }
        if v.moment.public {
            return v.record_only_home();
        }
        let mut view = story::View {
            w: &v.words,
            me,
            server: self.server(),
            now: v.moment.now,
            datasets: &[],
            starts: &[],
        };
        let Some(record) = &self.record else {
            return page(StatusCode::OK, view.off());
        };
        match self.behind(v, who, form).await {
            Gate::Open => {}
            Gate::JustOpened => return go(&story::link(&to, &pick)),
            Gate::Shut(status, why) => {
                return page(status, view.locked(&to, &pick, why.as_deref()));
            }
        }
        let recorded = record.datasets().await;
        let datasets = recorded.as_ref().map(Vec::as_slice).unwrap_or_default();
        let datasets: Vec<String> = datasets.iter().map(|d| d.name.clone()).collect();
        view.datasets = &datasets;
        let starts = self.starts(&datasets).await;
        view.starts = &starts;
        let answer = async {
            recorded?;
            let Some(first) = datasets.first() else {
                return Ok(view.off());
            };
            if !datasets.contains(&to.dataset) {
                to.dataset.clone_from(first);
            }
            let story = record.story(&to.dataset, &to.at, &who.name).await?;
            let picked = pick.day.as_ref();
            let picked = picked.map(|id| story.moments.iter().find(|m| m.id == *id));
            let compared = match picked.flatten() {
                Some(m) => {
                    let found = record.compared(&to.dataset, m, &to.at, &pick, &who.name);
                    Some((m, found.await))
                }
                None => None,
            };
            let found = match &compared {
                None if picked.is_some() => Found::Lost,
                None => Found::Nothing,
                Some((m, Ok(found))) => Found::There(m, found),
                Some((m, Err(t))) => Found::Untold(m, view.untold(t.said())),
            };
            Ok(view.story(&to, &story, &pick, found))
        };
        match answer.await {
            Ok(html) => page(StatusCode::OK, html),
            Err(versions::Trouble::Said(e)) => {
                let status = if e.code == "no_such_path" {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::CONFLICT
                };
                page(status, view.refused(&to, &e))
            }
            Err(t) => {
                tracing::warn!("no answer about the story of a folder: {t:?}");
                let silent = pages::silent(&v.words, me, self.server());
                page(StatusCode::BAD_GATEWAY, silent)
            }
        }
    }

    /// Who changed what, for owners at home. `form`: password and code, to open it.
    async fn record(
        &self,
        v: &Visit,
        who: &Who,
        me: &Me,
        q: Question,
        form: Option<&Form>,
    ) -> Reply {
        if who.role != Role::Owner {
            return v.refused(&Denied::NotAllowed);
        }
        if v.moment.public {
            return v.record_only_home();
        }
        // Whoever has an account here has a name.
        let known = self.spaces("", Typed::default()).await.known;
        let trail = Trail {
            w: &v.words,
            me,
            server: self.server(),
            now: v.moment.now,
            known: &known,
            past: self.versions.is_some(),
        };
        let Some(record) = &self.record else {
            return page(StatusCode::OK, trail.off());
        };
        match self.behind(v, who, form).await {
            Gate::Open => {}
            Gate::JustOpened => return go(&q.link()),
            Gate::Shut(status, why) => return page(status, trail.locked(&q, why.as_deref())),
        }
        let answer = async {
            let all = record.datasets().await?;
            let named = all.iter().find(|d| d.name == q.dataset);
            let Some(dataset) = named.or_else(|| all.first()) else {
                return Ok(trail.off());
            };
            // From the beginning of a day, so that the pages of one question stay one question.
            let days = usize::from(q.days);
            let since = text::days_back(v.moment.now, &v.words.zone, days + 1);
            let since = since.first().copied().filter(|_| days > 0);
            let found = record.events(dataset, &q, since, &who.name).await?;
            let view = self.source.view().await;
            let damaged = view.is_ok_and(|v| {
                let its = v.datasets.iter().filter(|d| d.name == dataset.name);
                its.flat_map(|d| &d.alerts)
                    .any(|a| a.code == "audit-damaged")
            });
            Ok(trail.events(&q, dataset, &all, &found, damaged))
        };
        match answer.await {
            Ok(html) => page(StatusCode::OK, html),
            Err(versions::Trouble::Said(e)) => page(StatusCode::CONFLICT, trail.refused(&q, &e)),
            Err(t) => {
                tracing::warn!("no answer about who changed what: {t:?}");
                let silent = pages::silent(&v.words, me, self.server());
                page(StatusCode::BAD_GATEWAY, silent)
            }
        }
    }

    /// Puts an alert aside, or takes it back. Only one that the server has now: it says how bad it is.
    /// Whoever came in without the code of the app gives it here, or they could hide what is wrong.
    async fn set_aside(&self, v: &Visit, path: &str, who: &Who, form: &Form) -> Result<(), Denied> {
        let m = v.moment;
        let (door, by) = (Arc::clone(&self.door), who.clone());
        let (dataset, code) = (
            field(form, "dataset").to_owned(),
            field(form, "alert").to_owned(),
        );
        if path == "/alert/back" {
            return apart(move || door.take_back(&by, (&dataset, &code), &m)).await;
        }
        if who.weak.is_some() {
            self.prove(v, who, form).await?;
        }
        let gone = || Denied::Refused(Refusal::Unknown);
        let view = self.source.view().await.map_err(|_| gone())?;
        let found = pages::to_do(&view);
        let found = found
            .iter()
            .find(|(d, a)| d.name == dataset && a.code == code);
        let new = found.and_then(|(d, a)| Aside::new(d, a, &by.name, m.now));
        let new = new.ok_or_else(gone)?;
        apart(move || door.put_aside(&by, new, &m)).await
    }

    async fn act(&self, v: &Visit, path: &str, form: Form) -> Reply {
        let (w, m, door) = (&v.words, v.moment, Arc::clone(&self.door));
        let action = ACTIONS.iter().find(|a| a.path == path);
        if v.moment.public && action.is_some_and(|a| a.home) {
            return v.only_home();
        }
        let goal = Goal::read(field(&form, "to"));
        match path {
            "/sign-in/language" => return spoken(go(&goal.through("/sign-in")), &form),
            "/sign-in" => {
                let came = apart(move || {
                    door.sign_in(
                        field(&form, "name").trim(),
                        field(&form, "password"),
                        field(&form, "code"),
                        &m,
                    )
                })
                .await;
                return match came {
                    Ok(Came { token, known }) => {
                        let next = if known {
                            v.known(&goal)
                        } else {
                            go(goal.link())
                        };
                        with_cookie(next, Some(&token))
                    }
                    Err(d) => {
                        let (status, text) = v.why(&d);
                        page(status, self.sign_in(v, &goal, Some(&text)))
                    }
                };
            }
            "/welcome" => {
                let code = secret::tidy_code(field(&form, "invitation"));
                let typed = code.clone();
                return match apart(move || door.welcome(&typed, &m)).await {
                    Ok((i, app)) => page(
                        StatusCode::OK,
                        forms::join(w, self.server(), &code, &i, &app, &goal, None),
                    ),
                    Err(d) => {
                        let (status, text) = v.why(&d);
                        page(status, forms::welcome(w, self.server(), &goal, Some(&text)))
                    }
                };
            }
            "/join" => return self.join(v, form).await,
            "/oidc/code" => return self.owner_code(v, &form).await,
            _ => {}
        }
        let Some(who) = self.who(v, true).await else {
            // Whoever wanted to go out is out. Anything else was not done, and the page says so.
            return if matches!(path, "/sign-out" | "/me/sessions") {
                go("/sign-in")
            } else {
                go(&format!("/sign-in?{NOT_DONE}"))
            };
        };
        let me = Me {
            name: who.name.clone(),
            role: who.role,
            weak: who.weak.is_some(),
        };
        if action.is_none() {
            return v.missing();
        }
        let name = field(&form, "name").to_owned();
        let (by, about) = (who.clone(), name.clone());
        let ending = match path {
            "/me/sessions" => Some(who.name.clone()),
            "/people/sessions" | "/people/remove" | "/people/again" => Some(name.clone()),
            _ => None,
        };
        let ended = match ending {
            Some(whose) => {
                let door = Arc::clone(&door);
                apart(move || Ok(door.shared_sessions(&whose))).await
            }
            None => Ok(Vec::new()),
        };
        let ended = ended.unwrap_or_default();
        let done = match path {
            "/past/recover" | "/past/find/recover" => {
                return self.past(v, &who, &me, path, Some(form)).await;
            }
            "/record/open" => {
                let q = Question::read(&form);
                return self.record(v, &who, &me, q, Some(&form)).await;
            }
            "/story/open" => {
                let to = (Place::read(&form), Pick::read(&form));
                return self.story(v, &who, &me, to, Some(&form)).await;
            }
            "/permissions/open" => {
                let to = Place::read(&form);
                return self.permissions(v, &who, &me, to, Some(&form)).await;
            }
            "/alert/aside" | "/alert/back" => {
                return match self.set_aside(v, path, &who, &form).await {
                    Ok(()) => go("/"),
                    Err(d) => v.refused(&d),
                };
            }
            "/me/connect" => return self.connect(v, &who, &form).await,
            "/me/disconnect" => return self.disconnect(v, &who, &form).await,
            "/me/password" => return self.change_password(v, &who, &form).await,
            "/me/no-code/on" => {
                let done = match self.prove(v, &who, &form).await {
                    Ok(()) => apart(move || door.allow_no_code(&by, &m)).await,
                    Err(d) => Err(d),
                };
                return match done {
                    Ok(()) => go("/me#no-code"),
                    Err(d) => {
                        let (status, text) = v.why(&d);
                        self.mine(v, &who, "/me", status, Some(&text))
                    }
                };
            }
            "/me/no-code/off" => {
                let own = who.name.clone();
                return match apart(move || door.ask_code(&by, &own, &m)).await {
                    Ok(ended) => {
                        self.give_back(ended);
                        go("/me#no-code")
                    }
                    Err(d) => v.refused(&d),
                };
            }
            "/people/no-code/off" => apart(move || door.ask_code(&by, &about, &m))
                .await
                .map(|ended| self.give_back(ended)),
            "/people/shared/look" | "/people/shared/on" | "/people/shared/off" => {
                return self.set_shared(v, &who, path, &form).await;
            }
            "/sign-out" => {
                let token = v.token.clone().unwrap_or_default();
                let stay = apart(move || {
                    let stay = door.stay(&token, &m);
                    door.sign_out(&token, &m);
                    Ok(stay)
                })
                .await;
                if let (Some(iam), Ok(Some(stay))) = (&self.iam, stay) {
                    iam.forget(stay.turn.lock().await.refresh.clone());
                }
                return with_cookie(go("/sign-in"), None);
            }
            "/me/colours" => {
                let chosen = Theme::named(field(&form, "theme")).name();
                return with_choice(go("/me#look"), THEME, chosen);
            }
            "/me/language" => return spoken(go("/me#look"), &form),
            "/me/sessions" => {
                let own = who.name.clone();
                return match apart(move || door.end_sessions(&by, &own, &m)).await {
                    Ok(()) => {
                        self.give_back(ended);
                        with_cookie(go("/sign-in"), None)
                    }
                    Err(d) => v.refused(&d),
                };
            }
            "/people/invite" => {
                let wanted = role_and_uid(&form);
                let (role, uid) = wanted.as_ref().copied().unwrap_or((Role::Person, None));
                let typed = Typed {
                    name: name.trim().to_owned(),
                    role,
                    uid,
                    ..Typed::default()
                };
                let made = async {
                    wanted?;
                    let (again, me, about) = (Arc::clone(&door), by.clone(), typed.name.clone());
                    apart(move || again.may_invite(&me, &about, role, uid, &m)).await?;
                    self.prove(v, &who, &form).await?;
                    let about = typed.name.clone();
                    apart(move || door.invite(&by, &about, role, uid, &m)).await
                };
                let made = made.await;
                return match made {
                    Ok(code) => page(
                        StatusCode::OK,
                        forms::invited(w, &me, self.server(), &v.host, name.trim(), &code, None),
                    ),
                    Err(d @ Denied::NotAllowed) => v.refused(&d),
                    Err(d) => {
                        let (status, text) = v.why(&d);
                        let typed = self.spaces("", typed).await;
                        page(
                            status,
                            forms::invite(w, &me, self.server(), &typed, Some(&text)),
                        )
                    }
                };
            }
            "/people/again" => {
                let made = async {
                    let (again, me, whom) = (Arc::clone(&door), by.clone(), about.clone());
                    apart(move || again.may_renew(&me, &whom)).await?;
                    self.prove(v, &who, &form).await?;
                    apart(move || door.renew(&by, &about, &m)).await
                };
                match made.await {
                    Ok((code, lasts)) => {
                        let hours = Some(lasts / 3600);
                        self.give_back(ended);
                        return page(
                            StatusCode::OK,
                            forms::invited(w, &me, self.server(), &v.host, &name, &code, hours),
                        );
                    }
                    Err(d) => Err(d),
                }
            }
            "/people/cancel" => apart(move || door.cancel(&by, &about, &m)).await,
            "/people/role" => match role_and_uid(&form) {
                Ok((role, uid)) => {
                    let ready = self.ready(v, &who, &about, Some(role), &form).await;
                    match ready {
                        Ok(()) => apart(move || door.set_role(&by, &about, role, uid, &m))
                            .await
                            .map(|ended| self.give_back(ended)),
                        Err(d) => Err(d),
                    }
                }
                Err(d) => Err(d),
            },
            "/people/sessions" => {
                // Otherwise whoever took over the shared sign-in could throw an owner out again and again.
                let (again, whose) = (Arc::clone(&door), about.clone());
                let weak = who.weak.is_some() && who.name.to_lowercase() != about.to_lowercase();
                let sure = if weak
                    && apart(move || Ok(again.is_owner(&whose)))
                        .await
                        .unwrap_or(true)
                {
                    self.prove(v, &who, &form).await
                } else {
                    Ok(())
                };
                match sure {
                    Ok(()) => apart(move || door.end_sessions(&by, &about, &m)).await,
                    Err(d) => Err(d),
                }
            }
            "/people/remove" if field(&form, "sure") == "yes" => {
                match self.ready(v, &who, &about, None, &form).await {
                    Ok(()) => apart(move || door.remove(&by, &about, &m)).await,
                    Err(d) => Err(d),
                }
            }
            _ => return v.missing(),
        };
        match done {
            Ok(()) => {
                self.give_back(ended);
                go("/people")
            }
            Err(
                d @ (Denied::Name
                | Denied::NotProved
                | Denied::Wait(_)
                | Denied::Busy
                | Denied::Refused(Refusal::LastOwner | Refusal::NoPassword)),
            ) => {
                let (status, text) = v.why(&d);
                let wanted = role_and_uid(&form).ok().filter(|_| path == "/people/role");
                let typed = wanted.map(|(role, uid)| Typed {
                    role,
                    uid,
                    ..Typed::default()
                });
                let wrong = Some((text.as_str(), typed));
                self.person(v, &who, &me, &name, status, wrong).await
            }
            Err(d) => v.refused(&d),
        }
    }

    /// Tells the shared sign-in that these sessions are over.
    fn give_back(&self, ended: Vec<Arc<Stay>>) {
        self.give_back_to(self.iam.as_ref().and_then(|iam| iam.connection()), ended);
    }

    /// The same to the one that was on.
    fn give_back_to(&self, to: Option<Arc<Connection>>, ended: Vec<Arc<Stay>>) {
        let Some(iam) = self.iam.clone().filter(|_| !ended.is_empty()) else {
            return;
        };
        tokio::spawn(async move {
            for stay in ended {
                iam.forget_at(to.as_deref(), stay.turn.lock().await.refresh.clone());
            }
        });
    }

    async fn join(&self, v: &Visit, form: Form) -> Reply {
        let (w, m, door) = (&v.words, v.moment, Arc::clone(&self.door));
        let code = secret::tidy_code(field(&form, "invitation"));
        let goal = Goal::read(field(&form, "to"));
        let typed = code.clone();
        let came =
            apart(move || door.join(&typed, field(&form, "password"), field(&form, "code"), &m))
                .await;
        let d = match came {
            Ok(token) => return with_cookie(go(goal.link()), Some(&token)),
            Err(d) => d,
        };
        let (status, mut text) = v.why(&d);
        if matches!(d, Denied::Wrong) {
            w.t(
                "Codice di verifica errato. Usa quello mostrato ora nell'app.",
                "Incorrect verification code. Use the one the app shows now.",
            )
            .clone_into(&mut text);
        }
        if matches!(d, Denied::Wrong | Denied::Password | Denied::Easy) {
            let (door, again) = (Arc::clone(&self.door), code.clone());
            if let Ok((i, app)) = apart(move || door.welcome(&again, &m)).await {
                return page(
                    status,
                    forms::join(w, self.server(), &code, &i, &app, &goal, Some(&text)),
                );
            }
        }
        page(status, forms::welcome(w, self.server(), &goal, Some(&text)))
    }
}

/// A short text that changes when a page would, for the script: it asks this often and loads a page only
/// if there is something new.
fn pulse(shown: Option<String>) -> Reply {
    let Some(shown) = shown else {
        return plain(StatusCode::BAD_GATEWAY, "");
    };
    let mut r = plain(StatusCode::OK, "");
    *r.body_mut() = Full::new(secret::fingerprint(shown.as_bytes()).into());
    r
}

/// What a page shows, without the time of the look.
fn news(v: &View) -> String {
    let mut v = v.clone();
    let looks = v.alerts_checked_at.is_some_and(|at| v.now - at < 120);
    v.alerts_checked_at = looks.then_some(0);
    // It moves by a second between two looks.
    v.started_at = None;
    v.now = 0;
    for d in &mut v.datasets {
        if let Some(last) = d.history.last_mut() {
            last.0 = 0;
        }
        if let Some(last) = d.days.last_mut() {
            last.at = 0;
        }
    }
    format!("{v:?}")
}

/// How many connections each address has, and with `true` each /64.
type Counts = Arc<Mutex<HashMap<(IpAddr, bool), usize>>>;

/// One connection or request of an address, for as long as it lasts.
struct Seat(Counts, IpAddr);

impl Seat {
    /// One device can take many addresses of its /64, so that has a limit too.
    const fn keys(ip: IpAddr, network: IpAddr) -> [(IpAddr, bool); 2] {
        [(ip, false), (network, true)]
    }

    /// `most`: of the address and of its /64.
    fn take(counts: &Counts, ip: IpAddr, most: [usize; 2]) -> Option<Self> {
        let keys = Self::keys(ip, place(ip));
        let mut all = counts.lock().unwrap_or_else(PoisonError::into_inner);
        let full = |(key, most)| all.get(key).is_some_and(|n| *n >= most);
        if keys.iter().zip(most).any(full) {
            return None;
        }
        for key in keys {
            *all.entry(key).or_insert(0) += 1;
        }
        Some(Self(Arc::clone(counts), ip))
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for key in Self::keys(self.1, place(self.1)) {
            if let Some(n) = all.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    all.remove(&key);
                }
            }
        }
    }
}

/// Serves until `stop` ends.
///
/// # Errors
///
/// If the address of the listener cannot be read.
pub async fn serve(
    site: Arc<Site>,
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    let (free, counts) = (Arc::new(Semaphore::new(MAX_CONNECTIONS)), Counts::default());
    tracing::info!("listening on https://{}", listener.local_addr()?);
    tokio::pin!(stop);
    loop {
        let (stream, peer) = tokio::select! {
            () = &mut stop => return Ok(()),
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let ip = peer.ip().to_canonical();
        // Closed before a byte is read.
        if !site.config.admits(ip) {
            tracing::debug!("refused {ip}: not in `networks`");
            continue;
        }
        let (Ok(permit), Some(seat)) = (
            Arc::clone(&free).try_acquire_owned(),
            Seat::take(&counts, ip, [MAX_FROM_ONE, MAX_FROM_NETWORK]),
        ) else {
            continue;
        };
        let (site, acceptor) = (Arc::clone(&site), acceptor.clone());
        tokio::spawn(async move {
            let _held = (permit, seat);
            let _ = tokio::time::timeout(LONGEST, connection(site, acceptor, stream, peer)).await;
        });
    }
}

async fn connection(site: Arc<Site>, acceptor: TlsAcceptor, stream: TcpStream, peer: SocketAddr) {
    let Ok(Ok(stream)) = tokio::time::timeout(PATIENCE, acceptor.accept(stream)).await else {
        return;
    };
    let service = service_fn(move |request| {
        let site = Arc::clone(&site);
        async move { Ok::<_, Infallible>(site.answer(Arrival::Home(peer.ip()), request).await) }
    });
    let served = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(PATIENCE)
        .max_buf_size(MAX_HEAD)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    if let Err(e) = served {
        tracing::debug!("{}: {e}", peer.ip());
    }
}

/// Opens the socket for the tunnel in a directory that only the tunnel can enter.
///
/// # Errors
///
/// If the directory is open to others, or another page listens there.
pub fn open_public(path: &Path) -> io::Result<UnixListener> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let md = std::fs::symlink_metadata(dir)?;
    let me = rustix::process::geteuid().as_raw();
    if !md.is_dir() || md.uid() != me || md.mode() & 0o027 != 0 {
        return Err(io::Error::other(format!(
            "{} must be a directory of the user that runs this (uid {me}) that its group may enter and nobody else (mode 2750)",
            dir.display()
        )));
    }
    match std::fs::symlink_metadata(path) {
        Ok(md) if !md.file_type().is_socket() => {
            return Err(io::Error::other(format!("{} is no socket", path.display())));
        }
        Ok(_) if std::os::unix::net::UnixStream::connect(path).is_ok() => {
            return Err(io::Error::other(format!("{} is in use", path.display())));
        }
        // What an earlier run left.
        Ok(_) => std::fs::remove_file(path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// Serves the tunnel until it is dropped.
pub async fn serve_public(site: Arc<Site>, listener: UnixListener) {
    let free = Arc::new(Semaphore::new(MAX_PUBLIC));
    loop {
        let Ok(permit) = Arc::clone(&free).acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let site = Arc::clone(&site);
        tokio::spawn(async move {
            let _held = permit;
            let service = service_fn(move |request| {
                let site = Arc::clone(&site);
                async move { Ok::<_, Infallible>(site.answer(Arrival::Public, request).await) }
            });
            // One request each: a connection that is closed while the tunnel sends the next form would lose it.
            let served = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(PATIENCE)
                .max_buf_size(MAX_HEAD)
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service);
            if let Ok(Err(e)) = tokio::time::timeout(LONGEST, served).await {
                tracing::debug!("tunnel: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_is_read_in_one_way_only() {
        let f = fields("name=Anna+Rossi&password=a%26b%3D%C3%A8&empty=").unwrap();
        assert_eq!(
            (
                field(&f, "name"),
                field(&f, "password"),
                field(&f, "empty"),
                field(&f, "no")
            ),
            ("Anna Rossi", "a&b=è", "", "")
        );
        let many = (0..17)
            .map(|i| format!("a{i}="))
            .collect::<Vec<_>>()
            .join("&");
        for bad in [
            "a", "a=1&a=2", "a=%", "a=%4", "a=%zz", "a=%ff", "a=%+1", &many,
        ] {
            assert!(fields(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_form_of_another_page_is_refused() {
        let ours = |pairs: &[(&'static str, &'static str)]| {
            let h = pairs
                .iter()
                .map(|(k, v)| (HeaderName::from_static(k), HeaderValue::from_static(v)))
                .collect();
            from_our_page(&h, "nero.local:9470")
        };
        assert!(ours(&[
            ("sec-fetch-site", "same-origin"),
            ("origin", "https://nero.local:9470")
        ]));
        assert!(
            ours(&[("sec-fetch-site", "same-origin")])
                && ours(&[("origin", "https://NERO.local:9470")])
        );
        for bad in [
            &[][..],
            &[("sec-fetch-site", "same-site")],
            &[("sec-fetch-site", "none")],
            &[("origin", "null")],
            &[("origin", "http://nero.local:9470")],
            &[("origin", "https://nero.local")],
            &[("origin", "https://nero.local:9470.evil.example")],
            &[
                ("sec-fetch-site", "cross-site"),
                ("origin", "https://nero.local:9470"),
            ],
            &[
                ("sec-fetch-site", "same-origin"),
                ("origin", "https://evil.example"),
            ],
        ] {
            assert!(!ours(bad), "{bad:?}");
        }
    }

    #[test]
    fn hosts_and_cookies_are_read_exactly() {
        for (host, name) in [
            ("Nero.Local:9470", "nero.local"),
            ("[fd00::1]:9470", "fd00::1"),
            ("10.0.0.1", "10.0.0.1"),
            ("", ""),
        ] {
            assert_eq!(bare(host), name);
        }
        let h = |v| HeaderMap::from_iter([(header::COOKIE, HeaderValue::from_static(v))]);
        assert_eq!(
            cookie(&h("a=b; __Host-nerofs=xyz; c=d"), COOKIE).as_deref(),
            Some("xyz")
        );
        assert_eq!(
            cookie(&h("nerofs=1; __Host-nerofs2=2; x__Host-nerofs=3"), COOKIE),
            None
        );
        let raw = |v: &[u8]| {
            HeaderMap::from_iter([(header::COOKIE, HeaderValue::from_bytes(v).unwrap())])
        };
        let beside = raw(b"x=\xc3\xa8; __Host-nerofs=abc; y=\xff");
        assert_eq!(cookie(&beside, COOKIE).as_deref(), Some("abc"));
        assert_eq!(cookie(&raw(b"__Host-nerofs=\xc3\xa8"), COOKIE), None);
    }
}
