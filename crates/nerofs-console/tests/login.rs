// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The shared sign-in, against a server that keeps the rules of the contract and makes mistakes on demand.
#![allow(clippy::unwrap_used, reason = "a failure is a failed test")]

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD as BASE64};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use nerofs_api::{Overview, Status};
use nerofs_console::auth::{Door, invitation};
use nerofs_console::config::Config;
use nerofs_console::iam::{Iam, Pace};
use nerofs_console::model::Role;
use nerofs_console::source::Source;
use nerofs_console::store::leave_invitation;
use nerofs_console::web::{ACTIONS, Arrival, Asks, Site};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{Value, json};
use tokio::net::{TcpListener, UnixListener};

const HOST: &str = "nero.local:9443";
const ISSUER: &str = "https://iam.example.org/oauth2/openid/nerofs";
const PASSWORD: &str = "a+long%26enough%3Done";
/// Never asks by itself while a test runs.
const CALM: Pace = Pace {
    ask: Duration::from_secs(600),
    end: Duration::from_secs(900),
    rest: Duration::from_secs(20),
};
/// Asks at every request, and forgives failures.
const EAGER: Pace = Pace {
    ask: Duration::ZERO,
    end: Duration::from_secs(900),
    rest: Duration::ZERO,
};
/// Asks at every request, and the time is always over.
const STRICT: Pace = Pace {
    ask: Duration::ZERO,
    end: Duration::ZERO,
    rest: Duration::ZERO,
};

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.unwrap().as_secs()
}

fn pair() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
}

fn fields(text: &str) -> HashMap<String, String> {
    let plain = |text: &str| {
        let (mut out, mut rest) = (Vec::new(), text.as_bytes());
        while let Some((first, more)) = rest.split_first() {
            rest = more;
            out.push(match first {
                b'%' => {
                    let hex = std::str::from_utf8(&more[..2]).unwrap();
                    rest = &more[2..];
                    u8::from_str_radix(hex, 16).unwrap()
                }
                b'+' => b' ',
                b => *b,
            });
        }
        String::from_utf8(out).unwrap()
    };
    text.split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (plain(k), plain(v)))
        .collect()
}

/// What goes wrong at the shared sign-in.
#[derive(Clone)]
enum Mood {
    Good,
    /// This stands in what it signs.
    Says(&'static str, Value),
    /// It signs with another key of the same name.
    OtherKey,
    /// It answers with this status and this error.
    Answers(u16, &'static str),
    /// It never answers.
    Hangs,
    /// It gives no token to stay.
    NoRefresh,
}

struct Theirs {
    mood: Mood,
    key: EcdsaKeyPair,
    sub: String,
    name: String,
    groups: Vec<String>,
    /// Codes that were not used: nonce and challenge.
    codes: HashMap<String, (String, String)>,
    /// The one token of each session that counts, with its nonce.
    refresh: HashMap<String, String>,
    count: u32,
    given_back: Vec<String>,
}

struct NeroId {
    theirs: Mutex<Theirs>,
    asked: AtomicU32,
}

impl NeroId {
    fn is(&self, sub: &str, name: &str, groups: &[&str]) {
        let mut t = self.theirs.lock().unwrap();
        (t.sub, t.name) = (sub.into(), name.into());
        t.groups = groups
            .iter()
            .map(|g| format!("{g}@iam.example.org"))
            .collect();
    }

    fn mood(&self, mood: Mood) {
        self.theirs.lock().unwrap().mood = mood;
    }

    /// What somebody does who signs in there: the address at which their browser comes back.
    fn signs_in(&self, address: &str) -> String {
        let (page, query) = address.split_once('?').unwrap();
        assert_eq!(page, "https://iam.example.org/ui/oauth2");
        let q = fields(query);
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], "nerofs");
        assert_eq!(q["redirect_uri"], format!("https://{HOST}/oidc/callback"));
        assert_eq!(q["scope"], "openid profile email groups offline_access");
        assert_eq!(q["code_challenge_method"], "S256");
        let mut t = self.theirs.lock().unwrap();
        t.count += 1;
        let code = format!("code-{}", t.count);
        t.codes.insert(
            code.clone(),
            (q["nonce"].clone(), q["code_challenge"].clone()),
        );
        format!("/oidc/callback?state={}&code={code}", q["state"])
    }

    fn keys(&self) -> Value {
        let t = self.theirs.lock().unwrap();
        let p = t.key.public_key().as_ref();
        json!({"keys": [{"kid": "k1", "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
               "x": BASE64.encode(&p[1..33]), "y": BASE64.encode(&p[33..65])}]})
    }

    fn token(&self, form: &HashMap<String, String>) -> (u16, Value) {
        let mut t = self.theirs.lock().unwrap();
        if let Mood::Answers(status, error) = &t.mood {
            return (*status, json!({"error": error}));
        }
        let over = (400, json!({"error": "invalid_grant"}));
        let nonce = if form["grant_type"] == "refresh_token" {
            // Each works once.
            let Some(nonce) = t.refresh.remove(&form["refresh_token"]) else {
                return over;
            };
            nonce
        } else {
            assert_eq!(
                form["redirect_uri"],
                format!("https://{HOST}/oidc/callback")
            );
            let Some((nonce, challenge)) = t.codes.remove(&form["code"]) else {
                return over;
            };
            let proof = BASE64.encode(digest(&SHA256, form["code_verifier"].as_bytes()));
            if proof != challenge {
                return over;
            }
            nonce
        };
        t.count += 1;
        let refresh = format!("refresh-{}", t.count);
        t.refresh.insert(refresh.clone(), nonce.clone());
        let mut body = json!({"iss": ISSUER, "sub": t.sub, "aud": "nerofs", "azp": "nerofs", "nonce": nonce,
            "auth_time": now(), "iat": now(), "exp": now() + 900, "groups": t.groups,
            "preferred_username": format!("{}@iam.example.org", t.name)});
        if let Mood::Says(name, value) = &t.mood {
            body[*name] = value.clone();
        }
        let part = |v: &Value| BASE64.encode(v.to_string());
        let signed = format!(
            "{}.{}",
            part(&json!({"alg": "ES256", "kid": "k1"})),
            part(&body)
        );
        let other = pair();
        let key = if matches!(t.mood, Mood::OtherKey) {
            &other
        } else {
            &t.key
        };
        let signature = key.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
        let mut answer = json!({"access_token": "a", "token_type": "Bearer", "expires_in": 900,
            "id_token": format!("{signed}.{}", BASE64.encode(signature)), "refresh_token": refresh});
        if matches!(t.mood, Mood::NoRefresh) {
            answer.as_object_mut().unwrap().remove("refresh_token");
        }
        (200, answer)
    }

    async fn answer(&self, r: Request<hyper::body::Incoming>) -> Response<Full<Bytes>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        // NeroID answers to nothing else.
        assert_eq!(r.headers()["host"], "iam.example.org");
        let path = r.uri().path().to_owned();
        let basic = r.headers().get("authorization").cloned();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        let form = fields(std::str::from_utf8(&body).unwrap());
        if matches!(self.theirs.lock().unwrap().mood, Mood::Hangs) {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        let ours = || {
            let want = format!("Basic {}", BASE64_STANDARD.encode("nerofs:the-secret"));
            assert_eq!(basic.as_ref().unwrap(), want.as_str());
        };
        let (status, value) = match path.as_str() {
            "/oauth2/openid/nerofs/.well-known/openid-configuration" => (
                200,
                json!({"issuer": ISSUER,
                "authorization_endpoint": "https://iam.example.org/ui/oauth2",
                "token_endpoint": "https://iam.example.org/oauth2/token",
                "revocation_endpoint": "https://iam.example.org/oauth2/token/revoke",
                "jwks_uri": "https://iam.example.org/oauth2/openid/nerofs/public_key.jwk"}),
            ),
            "/oauth2/openid/nerofs/public_key.jwk" => (200, self.keys()),
            "/oauth2/token" => {
                ours();
                self.token(&form)
            }
            "/oauth2/token/revoke" => {
                ours();
                let mut t = self.theirs.lock().unwrap();
                t.refresh.remove(&form["token"]);
                t.given_back.push(form["token"].clone());
                (200, json!({}))
            }
            _ => (404, json!({})),
        };
        let mut r = Response::new(Full::new(Bytes::from(value.to_string())));
        *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
        r
    }

    /// Starts it, for a name that no name server knows. Its address, and its authority as a file.
    async fn start() -> (Arc<Self>, SocketAddr, String) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority = ca.self_signed(&ca_key).unwrap().pem();
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["iam.example.org".to_owned()])
            .unwrap()
            .signed_by(&key, &Issuer::new(ca, ca_key))
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let me = Arc::new(Self {
            theirs: Mutex::new(Theirs {
                mood: Mood::Good,
                key: pair(),
                sub: String::new(),
                name: String::new(),
                groups: vec![],
                codes: HashMap::new(),
                refresh: HashMap::new(),
                count: 0,
                given_back: vec![],
            }),
            asked: AtomicU32::new(0),
        });
        let all = Arc::clone(&me);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (tls, me) = (tls.clone(), Arc::clone(&all));
                tokio::spawn(async move {
                    let Ok(stream) = tls.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(|r| {
                        let me = Arc::clone(&me);
                        async move { Ok::<_, Infallible>(me.answer(r).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (me, address, authority)
    }
}

/// A browser: it keeps the two cookies.
#[derive(Default, Clone)]
struct Browser {
    session: String,
    attempt: String,
    /// The key in the app of its owner.
    key: String,
}

struct Got {
    status: u16,
    body: String,
    location: String,
}

struct Home {
    site: Arc<Site>,
    iam: Arc<NeroId>,
    address: SocketAddr,
    dir: tempfile::TempDir,
}

/// What the server says about its storage: nothing special.
fn storage(path: &str) -> String {
    if path.ends_with("/quotas") {
        return json!({"quotas": [], "next": null}).to_string();
    }
    let status = Status {
        version: "1".into(),
        uptime_seconds: 1,
        datasets: vec![],
        alerts_checked_at: Some(1),
    };
    let overview = Overview {
        status,
        places: vec![],
        shares: vec![],
        spaces: vec![],
        backups: None,
    };
    serde_json::to_string(&overview).unwrap()
}

impl Home {
    async fn new(pace: Pace) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let (iam, address, authority) = NeroId::start().await;
        std::fs::write(dir.path().join("ca.pem"), authority).unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "the-secret\n").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o640)).unwrap();
        let view = UnixListener::bind(dir.path().join("view.sock")).unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = view.accept().await.unwrap();
                let service = service_fn(|r: Request<hyper::body::Incoming>| async move {
                    let text = storage(r.uri().path());
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(text))))
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service),
                );
            }
        });
        let site = Arc::new(Self::site(dir.path(), address, pace, "nerofs"));
        Self {
            site,
            iam,
            address,
            dir,
        }
    }

    /// The same after the end of the program and a new start.
    fn restarted(self, client: &str) -> Self {
        let Self {
            site,
            iam,
            address,
            dir,
        } = self;
        drop(site);
        let site = Arc::new(Self::site(dir.path(), address, CALM, client));
        Self {
            site,
            iam,
            address,
            dir,
        }
    }

    fn site(dir: &std::path::Path, address: SocketAddr, pace: Pace, client: &str) -> Site {
        let text = format!(
            "listen = \"127.0.0.1:0\"\nhosts = [\"nero.local\", \"127.0.0.1\"]\nnetworks = [\"127.0.0.0/8\"]\ntime_zone = \"UTC\"\nstate_dir = {dir:?}\n[public]\nhost = \"nerofs.example.org\"\n[login]\nissuer = \"{ISSUER}\"\nclient_id = \"{client}\"\nsecret_file = {:?}\nca_file = {:?}\nserver = \"{address}\"\npage = \"https://{HOST}\"\n",
            dir.join("secret"),
            dir.join("ca.pem"),
        );
        let config = Config::parse(&text).unwrap();
        let source = Source::open(
            &dir.join("view.sock"),
            "nero".into(),
            config.names.clone(),
            config.zone.clone(),
            dir,
        )
        .unwrap();
        let login = Iam::open(config.login.clone().unwrap(), dir, pace);
        Site::new(config, Door::open(dir).unwrap(), source).with_login(login)
    }

    async fn send(
        &self,
        b: &mut Browser,
        arrival: Arrival,
        host: &str,
        path: &str,
        form: Option<&str>,
    ) -> Got {
        let mut r = Request::get(path).header("host", host).header(
            "cookie",
            format!(
                "__Host-nerofs={}; __Host-nerofs-login={}",
                b.session, b.attempt
            ),
        );
        if form.is_some() {
            r = r
                .method("POST")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded");
        }
        let r = r.body(Full::from(form.unwrap_or_default().to_owned()));
        let r = self.site.answer(arrival, r.unwrap()).await;
        for c in r.headers().get_all("set-cookie") {
            let c = c.to_str().unwrap();
            let (pair, rest) = c.split_once(';').unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            assert!(rest.contains("Path=/; Secure; HttpOnly"), "{c}");
            match name {
                "__Host-nerofs" => {
                    assert!(rest.contains("SameSite=Strict"), "{c}");
                    value.clone_into(&mut b.session);
                }
                other => {
                    assert_eq!(other, "__Host-nerofs-login");
                    assert!(rest.contains("SameSite=Lax"), "{c}");
                    value.clone_into(&mut b.attempt);
                }
            }
        }
        let location = r.headers().get("location");
        Got {
            status: r.status().as_u16(),
            location: location.map_or(String::new(), |l| l.to_str().unwrap().to_owned()),
            body: String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap(),
        }
    }

    async fn get(&self, b: &mut Browser, path: &str) -> Got {
        let home = Arrival::Home("127.0.0.1".parse::<IpAddr>().unwrap());
        self.send(b, home, HOST, path, None).await
    }

    async fn post(&self, b: &mut Browser, path: &str, form: &str) -> Got {
        let home = Arrival::Home("127.0.0.1".parse::<IpAddr>().unwrap());
        self.send(b, home, HOST, path, Some(form)).await
    }

    /// Somebody with a password here. Three codes of the app are left for them: this takes the oldest.
    async fn local(&self, name: &str, role: Role, uid: Option<u32>) -> Browser {
        let (code, i) = invitation(name, role, uid, i64::try_from(now()).unwrap()).unwrap();
        leave_invitation(self.dir.path(), &i).unwrap();
        let mut b = Browser::default();
        let page = self
            .post(&mut b, "/welcome", &format!("invitation={code}"))
            .await;
        let key = page.body.split("Enter this key in the app:").nth(1);
        let key = key.unwrap().split("<code>").nth(1).unwrap();
        key.split('<').next().unwrap().clone_into(&mut b.key);
        let six = app(&b.key, -1);
        let form = format!("invitation={code}&password={PASSWORD}&code={six}&name=x");
        let came = self.post(&mut b, "/join", &form).await;
        assert_eq!(came.status, 303, "{}", came.body);
        b
    }

    /// An owner who turned the shared sign-in on.
    async fn on(&self, passwords: bool) -> Browser {
        let mut ada = self.local("Ada", Role::Owner, None).await;
        let r = self.turn_on(&mut ada, 0, passwords).await;
        assert_eq!((r.status, r.location.as_str()), (303, "/people/shared"));
        ada
    }

    async fn turn_on(&self, b: &mut Browser, ahead: i64, passwords: bool) -> Got {
        let page = self.post(b, "/people/shared/look", "").await;
        assert_eq!(page.status, 200, "{}", page.body);
        let mark = page.body.split("name=\"mark\" value=\"").nth(1).unwrap();
        let mark = mark.split('"').next().unwrap();
        let mut form = format!("mark={mark}&same=yes&{}", proof(b, ahead));
        if passwords {
            form.push_str("&passwords=yes");
        }
        self.post(b, "/people/shared/on", &form).await
    }

    /// From the button to the answer when the browser is back.
    async fn through(&self, b: &mut Browser) -> Got {
        let out = self.get(b, "/oidc/start").await;
        assert_eq!(out.status, 303, "{}", out.body);
        let back = self.iam.signs_in(&out.location);
        self.get(b, &back).await
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log.jsonl")).unwrap()
    }
}

fn proof(b: &Browser, ahead: i64) -> String {
    format!("password={PASSWORD}&code={}", app(&b.key, ahead))
}

/// An authenticator app (RFC 6238). `ahead`: how many codes after the one of now.
fn app(key: &str, ahead: i64) -> String {
    let (mut bits, mut n, mut secret) = (0_u64, 0, Vec::new());
    for c in key.bytes() {
        let v = if c.is_ascii_uppercase() {
            c - b'A'
        } else {
            c - b'2' + 26
        };
        bits = (bits << 5) | u64::from(v);
        n += 5;
        if n >= 8 {
            n -= 8;
            secret.push(u8::try_from((bits >> n) & 0xff).unwrap());
        }
    }
    let step = (now() / 30).checked_add_signed(ahead).unwrap();
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let mac = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let at = usize::from(mac.as_ref()[19] & 15);
    let four = u32::from_be_bytes(mac.as_ref()[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", four % 1_000_000)
}

const VIEWER: &str = "nero_nerofs_viewer";
const PERSON: &str = "nero_nerofs_person";

#[tokio::test(flavor = "multi_thread")]
async fn it_is_off_until_an_owner_accepts_its_keys() {
    let h = Home::new(CALM).await;
    let mut nobody = Browser::default();
    let page = h.get(&mut nobody, "/sign-in").await;
    assert!(!page.body.contains("/oidc/"), "{}", page.body);
    for path in ["/oidc/start", "/oidc/callback?state=a&code=b"] {
        assert_eq!(h.get(&mut nobody, path).await.location, "/sign-in");
    }
    assert_eq!(h.iam.asked.load(Ordering::SeqCst), 0);

    let mut ada = h.local("Ada", Role::Owner, None).await;
    let mut vera = h.local("Vera", Role::Viewer, None).await;
    assert_eq!(h.get(&mut vera, "/people/shared").await.status, 403);
    for path in ["look", "on", "off"] {
        let r = h
            .post(&mut vera, &format!("/people/shared/{path}"), "same=yes")
            .await;
        assert_eq!(r.status, 403, "{path}");
    }
    // Without having looked, and with something else than what was shown.
    for mark in ["", "0000"] {
        let form = format!("mark={mark}&same=yes&{}", proof(&ada, 0));
        let r = h.post(&mut ada, "/people/shared/on", &form).await;
        assert_eq!(r.status, 400);
    }
    // The keys are on the page, for people to compare.
    let page = h.post(&mut ada, "/people/shared/look", "").await;
    let k = &h.iam.keys()["keys"][0];
    let text = format!(
        r#"{{"crv":"P-256","kty":"EC","x":{},"y":{}}}"#,
        k["x"], k["y"]
    );
    let print = BASE64.encode(digest(&SHA256, text.as_bytes()));
    assert!(page.body.contains(&print), "{}", page.body);
    // Without the right code of the app nothing is on.
    let mark = page.body.split("name=\"mark\" value=\"").nth(1).unwrap();
    let mark = mark.split('"').next().unwrap();
    let form = format!("mark={mark}&same=yes&password={PASSWORD}&code=000000");
    let r = h.post(&mut ada, "/people/shared/on", &form).await;
    assert_eq!(r.status, 403);
    assert_eq!(h.get(&mut nobody, "/oidc/start").await.location, "/sign-in");

    let r = h.turn_on(&mut ada, 0, false).await;
    assert_eq!((r.status, r.location.as_str()), (303, "/people/shared"));
    let page = h.get(&mut nobody, "/sign-in").await;
    assert!(page.body.contains("/oidc/start"), "{}", page.body);

    // It is still on after a restart, and off when the configuration names another one.
    let mut before = h;
    for (client, want) in [("nerofs", true), ("other", false)] {
        let again = before.restarted(client);
        let page = again.get(&mut Browser::default(), "/sign-in").await;
        assert_eq!(page.body.contains("/oidc/start"), want, "{client}");
        before = again;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn somebody_new_gets_the_role_of_their_group_and_no_space() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(false).await;
    let mut b = Browser::default();
    h.iam.is("s-anna", "anna", &[PERSON]);
    let r = h.through(&mut b).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("http-equiv=\"refresh\""), "{}", r.body);
    assert!(!b.session.is_empty() && b.attempt.is_empty());
    let page = h.get(&mut b, "/").await;
    assert!(
        page.body.contains("anna") && page.body.contains("Space not assigned"),
        "{}",
        page.body
    );
    assert_eq!(h.get(&mut b, "/people").await.status, 403);
    let page = h.get(&mut ada, "/people").await;
    assert!(page.body.contains("anna") && page.body.contains("NeroID"));

    // The highest group counts. The same person keeps the same account, whatever they are called now.
    h.iam.is("s-anna", "anna2", &[PERSON, VIEWER]);
    let mut again = Browser::default();
    h.through(&mut again).await;
    let page = h.get(&mut again, "/me").await;
    assert!(page.body.contains("anna") && !page.body.contains("anna2"));
    assert_eq!(h.get(&mut again, "/space").await.status, 200);
    // Whoever has no password here cannot give up the only way in, or use one.
    let form = format!("password={PASSWORD}&code=000000");
    let r = h.post(&mut again, "/me/disconnect", &form).await;
    assert_eq!(r.status, 403);
    let form = format!("name=anna&password={PASSWORD}&code=000000");
    let r = h.post(&mut Browser::default(), "/sign-in", &form).await;
    assert_eq!(r.status, 403);
    // Nobody becomes an owner with a password that they do not have.
    let r = h
        .post(&mut ada, "/people/role", "name=anna&role=owner&uid=")
        .await;
    assert_ne!(r.status, 303);
}

#[tokio::test(flavor = "multi_thread")]
async fn whoever_has_no_group_or_the_name_of_another_stays_out() {
    let h = Home::new(CALM).await;
    let _ada = h.on(true).await;
    h.local("Vera", Role::Viewer, None).await;
    for (sub, name, groups, status, reason) in [
        ("s-1", "carl", vec![], 403, "no_role"),
        // To be an owner there means nothing here.
        ("s-1", "carl", vec!["nero_owners"], 403, "no_role"),
        ("s-1", "carl", vec!["nero_nerofs_owner"], 403, "no_role"),
        // Never the account of somebody else, only because of the name.
        ("s-2", "vera", vec![VIEWER], 409, "name_taken"),
        ("s-2", "ADA", vec![VIEWER], 409, "name_taken"),
        ("s-2", "", vec![VIEWER], 409, ""),
    ] {
        h.iam.is(sub, name, &groups);
        let mut b = Browser::default();
        let r = h.through(&mut b).await;
        assert_eq!(r.status, status, "{name} {groups:?}");
        assert!(b.session.is_empty() && b.attempt.is_empty());
        assert!(h.log().contains(reason), "{reason}");
    }
    // What was given to somebody who stayed out goes back.
    for _ in 0..50 {
        if h.iam.theirs.lock().unwrap().refresh.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.iam.theirs.lock().unwrap().refresh.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_browser_that_asked_comes_in_and_only_once() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    let start = async |b: &mut Browser| {
        let out = h.get(b, "/oidc/start").await;
        h.iam.signs_in(&out.location)
    };
    // Somebody sends their own way in to another browser, which would then be signed in as them.
    let (mut carl, mut other) = (Browser::default(), Browser::default());
    let back = start(&mut carl).await;
    assert_eq!(h.get(&mut other, &back).await.status, 400);
    let foreign = start(&mut other).await;
    assert_eq!(h.get(&mut carl, &foreign).await.status, 400);
    // That was the end of the attempt, so even the right one is too late.
    assert_eq!(h.get(&mut carl, &back).await.status, 400);
    assert!(carl.session.is_empty() && other.session.is_empty());

    for change in [
        "&error=access_denied",
        "&iss=https%3A%2F%2Fevil.example.org",
        "&code=",
    ] {
        let mut b = Browser::default();
        let back = start(&mut b).await;
        let r = h.get(&mut b, &format!("{back}{change}")).await;
        assert_eq!(r.status, 400, "{change}");
        assert!(b.session.is_empty() && !r.body.contains("access_denied"));
    }
    // A code for another attempt does not fit to our proof.
    let (mut b, mut c) = (Browser::default(), Browser::default());
    let (mine, theirs) = (start(&mut b).await, start(&mut c).await);
    let code = theirs.split("code=").nth(1).unwrap();
    let mixed = format!("{}code={code}", mine.split("code=").next().unwrap());
    assert_eq!(h.get(&mut b, &mixed).await.status, 400);
    assert!(b.session.is_empty());

    // The right way works once.
    let mut b = Browser::default();
    let back = start(&mut b).await;
    let before = b.clone();
    assert_eq!(h.get(&mut b, &back).await.status, 200);
    assert_eq!(h.get(&mut before.clone(), &back).await.status, 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_errs_lets_nobody_in() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(false).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    for (mood, status) in [
        (Mood::Says("aud", json!("neronet")), 400),
        (
            Mood::Says("iss", json!("https://iam.example.org/other")),
            400,
        ),
        (Mood::Says("nonce", json!("other")), 400),
        (Mood::Says("exp", json!(1000)), 400),
        (Mood::Says("sub", json!(null)), 400),
        (Mood::Answers(400, "invalid_grant"), 400),
        (Mood::Answers(401, "invalid_client"), 502),
        (Mood::Answers(302, ""), 502),
        (Mood::Answers(503, ""), 502),
        (Mood::NoRefresh, 502),
        (Mood::Hangs, 502),
        // Last, because the owner has to act then.
        (Mood::OtherKey, 502),
    ] {
        h.iam.mood(mood);
        let mut b = Browser::default();
        let r = h.through(&mut b).await;
        assert_eq!(r.status, status, "{}", r.body);
        assert!(b.session.is_empty());
    }
    assert!(h.log().contains("new_key") && h.log().contains("bad_token"));
    h.iam.mood(Mood::Good);
    let page = h.get(&mut ada, "/people").await;
    assert!(
        page.body
            .contains("a signing key that hasn't been accepted"),
        "{}",
        page.body
    );
    // Ada is still in, with her own password.
    assert_eq!(h.get(&mut ada, "/people/shared").await.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_is_connected_only_by_whoever_is_signed_in_to_it() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(false).await;
    let mut vera = h.local("Vera", Role::Viewer, None).await;
    h.iam.is("s-vera", "v.rossi", &[VIEWER]);
    // Not without password and code.
    let r = h
        .post(&mut vera, "/me/connect", "password=x&code=000000")
        .await;
    assert_eq!(r.status, 403);
    let form = proof(&vera, 0);
    let r = h.post(&mut vera, "/me/connect", &form).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    // They have to prove there who they are, and the page says who that was.
    assert!(to.contains("&prompt=login"), "{to}");
    let back = h.iam.signs_in(&to);
    let r = h.get(&mut vera, &back).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("v.rossi") && !r.body.contains("http-equiv"));
    let page = h.get(&mut vera, "/me").await;
    assert!(page.body.contains("<p>Connected</p>"), "{}", page.body);
    // From now on a block there counts here, so the password alone is no way around it.
    let form = format!("name=Vera&{}", proof(&vera, 1));
    let r = h.post(&mut Browser::default(), "/sign-in", &form).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("Your account is connected"), "{}", r.body);
    let mut again = Browser::default();
    h.through(&mut again).await;
    assert!(h.get(&mut again, "/me").await.body.contains("Vera"));
    // As an owner she needs the code of the app, which this session never gave.
    let form = format!("name=Vera&role=owner&uid=&{}", proof(&ada, 1));
    let r = h.post(&mut ada, "/people/role", &form).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(
        h.get(&mut again, "/people").await.location,
        "/sign-in?to=%2Fpeople"
    );
    // What this session held is given back, as before what connecting needed.
    let returned = || h.iam.theirs.lock().unwrap().given_back.len();
    for _ in 0..100 {
        if returned() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(returned(), 2);

    // Nobody else can be connected with the same person there.
    let mut carl = h.local("Carl", Role::Viewer, None).await;
    let form = proof(&carl, 0);
    let r = h.post(&mut carl, "/me/connect", &form).await;
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let back = h.iam.signs_in(&to);
    assert_eq!(h.get(&mut carl, &back).await.status, 409);
    let page = h.get(&mut carl, "/me").await;
    assert!(!page.body.contains("<p>Connected</p>"));
}

/// A lost phone is often signed in at the shared sign-in too.
#[tokio::test]
async fn a_new_access_closes_the_way_through_the_shared_sign_in_too() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(true).await;
    let mut vera = h.local("Vera", Role::Viewer, None).await;
    h.iam.is("s-vera", "v.rossi", &[VIEWER]);
    let form = proof(&vera, 0);
    let r = h.post(&mut vera, "/me/connect", &form).await;
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let back = h.iam.signs_in(&to);
    assert_eq!(h.get(&mut vera, &back).await.status, 200);
    let mut phone = Browser::default();
    h.through(&mut phone).await;
    assert!(h.get(&mut phone, "/me").await.body.contains("Vera"));
    // One more is on its way while the owner decides.
    let mut late = Browser::default();
    let out = h.get(&mut late, "/oidc/start").await;
    let back = h.iam.signs_in(&out.location);

    let form = format!("name=Vera&{}", proof(&ada, 1));
    let r = h.post(&mut ada, "/people/again", &form).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let code = r.body.split("class=\"big\">").nth(1).unwrap();
    let code = code.split('<').next().unwrap().to_owned();
    assert_eq!(h.get(&mut phone, "/me").await.location, "/sign-in?to=%2Fme");
    let r = h.get(&mut late, &back).await;
    assert_eq!(r.status, 403, "{}", r.body);
    let r = h.through(&mut phone).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body.contains("Your sign-in was reset"), "{}", r.body);
    assert!(h.log().contains("{\"not_welcome\":\"closed\"}"));
    // Taken back, it opens nothing again, and the page of the people says so.
    let r = h.post(&mut ada, "/people/cancel", "name=Vera").await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(h.through(&mut phone).await.status, 403);
    let r = h
        .post(&mut phone, "/welcome", &format!("invitation={code}"))
        .await;
    assert_eq!(r.status, 403);
    let page = h.get(&mut ada, "/people").await.body;
    assert!(page.contains("sign-in reset pending"), "{page}");
    let page = h.get(&mut ada, "/person?name=Vera").await.body;
    assert!(page.contains("action=\"/people/again\""), "{page}");
}

/// The password of an owner is the way in when the shared sign-in fails, so a missing file must not close that too.
#[tokio::test(flavor = "multi_thread")]
async fn without_the_secret_owners_still_come_in_and_nobody_gets_around_it() {
    let h = Home::new(CALM).await;
    let ada = h.on(false).await;
    let mut vera = h.local("Vera", Role::Viewer, None).await;
    h.iam.is("s-vera", "vera", &[VIEWER]);
    let form = proof(&vera, 0);
    let r = h.post(&mut vera, "/me/connect", &form).await;
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let back = h.iam.signs_in(&to);
    assert_eq!(h.get(&mut vera, &back).await.status, 200);

    std::fs::remove_file(h.dir.path().join("secret")).unwrap();
    let again = h.restarted("nerofs");
    let mut b = Browser::default();
    let form = format!("name=Ada&{}", proof(&ada, 1));
    let r = again.post(&mut b, "/sign-in", &form).await;
    assert_eq!(r.status, 303, "{}", r.body);
    for path in ["/people", "/people/shared"] {
        let page = again.get(&mut b, path).await;
        assert!(
            page.body.contains("the client secret file"),
            "{}",
            page.body
        );
    }
    let r = again.post(&mut b, "/people/shared/look", "").await;
    assert!(
        r.status == 502 && r.body.contains("The NeroID client secret file"),
        "{}",
        r.body
    );
    // Whoever has to come in there still has to.
    let form = format!("name=Vera&{}", proof(&vera, 1));
    let r = again.post(&mut Browser::default(), "/sign-in", &form).await;
    assert!(
        r.status == 403 && r.body.contains("Your account is connected"),
        "{}",
        r.body
    );
    let r = again.get(&mut Browser::default(), "/oidc/start").await;
    assert_ne!(r.status, 500);
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_everywhere_ends_it_there_too() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    let (mut b, mut c) = (Browser::default(), Browser::default());
    h.through(&mut b).await;
    h.through(&mut c).await;
    assert_eq!(h.iam.theirs.lock().unwrap().refresh.len(), 2);
    let r = h.post(&mut b, "/me/sessions", "").await;
    assert_eq!(r.location, "/sign-in");
    assert_eq!(h.get(&mut c, "/me").await.location, "/sign-in?to=%2Fme");
    for _ in 0..100 {
        if h.iam.theirs.lock().unwrap().refresh.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.iam.theirs.lock().unwrap().refresh.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_connects_a_session_that_somebody_else_left_open() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    let mut vera = h.local("Vera", Role::Viewer, None).await;
    h.iam.is("s-bob", "bob", &[VIEWER]);
    for (ahead, proved) in [(0, json!(now() - 3600)), (1, json!(null))] {
        h.iam.mood(Mood::Says("auth_time", proved));
        let form = proof(&vera, ahead);
        let r = h.post(&mut vera, "/me/connect", &form).await;
        let to = r.body.split("content=\"0;url=").nth(1).unwrap();
        let to = to.split('"').next().unwrap().replace("&amp;", "&");
        // The question can be taken out on the way.
        let back = h.iam.signs_in(&to.replace("&prompt=login", ""));
        let r = h.get(&mut vera, &back).await;
        assert_eq!(r.status, 403, "{}", r.body);
        let page = h.get(&mut vera, "/me").await;
        assert!(!page.body.contains("<p>Connected</p>"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_needs_the_code_of_the_app_too_and_nothing_there_changes_that() {
    let h = Home::new(EAGER).await;
    let mut ada = h.on(false).await;
    let mut bea = h.local("Bea", Role::Owner, None).await;
    h.iam.is("s-bea", "bea", &[VIEWER]);
    let form = proof(&bea, 0);
    let r = h.post(&mut bea, "/me/connect", &form).await;
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let back = h.iam.signs_in(&to);
    assert_eq!(h.get(&mut bea, &back).await.status, 200);
    // Her session with the password goes on.
    assert_eq!(h.get(&mut bea, "/people").await.status, 200);

    let mut b = Browser::default();
    let r = h.through(&mut b).await;
    assert!(
        r.body.contains("/oidc/code") && b.session.is_empty(),
        "{}",
        r.body
    );
    for _ in 0..2 {
        let r = h.post(&mut b, "/oidc/code", "code=000000").await;
        assert_eq!(r.status, 403);
        assert!(r.body.contains("/oidc/code"), "{}", r.body);
    }
    // The third wrong one ends the attempt.
    let r = h.post(&mut b, "/oidc/code", "code=000000").await;
    assert!(!r.body.contains("action=\"/oidc/code\"") && b.attempt.is_empty());
    let six = app(&bea.key, 1);
    let r = h.post(&mut b, "/oidc/code", &format!("code={six}")).await;
    assert_eq!(r.status, 400);

    h.through(&mut b).await;
    let six = app(&bea.key, 1);
    let r = h.post(&mut b, "/oidc/code", &format!("code={six}")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // Still an owner after it was asked again, although it says viewer.
    assert_eq!(h.get(&mut b, "/people").await.status, 200);
    // But only somebody with a password here decides about the shared sign-in itself.
    let r = h.post(&mut b, "/people/shared/look", "").await;
    assert_eq!(r.status, 403);
    assert!(
        r.body.contains("sign in with your NeroFS password"),
        "{}",
        r.body
    );

    // Whoever is no owner any more is asked about there, so a session with the password, of which nobody asks, ends.
    let form = format!("name=Bea&role=viewer&uid=&{}", proof(&ada, 1));
    let r = h.post(&mut ada, "/people/role", &form).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(h.get(&mut bea, "/me").await.location, "/sign-in?to=%2Fme");
    assert_eq!(h.get(&mut b, "/me").await.status, 200);
    assert_eq!(h.get(&mut b, "/people").await.status, 403);
}

/// Bea, an owner with a password here, connected, in the browser in which she connected.
async fn bea(h: &Home) -> Browser {
    let mut bea = h.local("Bea", Role::Owner, None).await;
    h.iam.is("s-bea", "bea", &[VIEWER]);
    let form = proof(&bea, 0);
    let r = h.post(&mut bea, "/me/connect", &form).await;
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let back = h.iam.signs_in(&to);
    assert_eq!(h.get(&mut bea, &back).await.status, 200);
    bea
}

/// The same, and she decided to come in without the code.
async fn bea_without_code(h: &Home) -> Browser {
    let mut bea = bea(h).await;
    let form = proof(&bea, 1);
    let r = h.post(&mut bea, "/me/no-code/on", &form).await;
    assert_eq!(
        (r.status, r.location.as_str()),
        (303, "/me#no-code"),
        "{}",
        r.body
    );
    bea
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_decided_so_comes_in_without_the_code() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    let mut local = bea(&h).await;
    // Off until she says so, and without password and code she does not.
    let r = h.post(&mut local, "/me/no-code/on", "").await;
    assert_eq!(r.status, 403);
    let mut b = Browser::default();
    assert!(h.through(&mut b).await.body.contains("/oidc/code"));
    let form = proof(&local, 1);
    let r = h.post(&mut local, "/me/no-code/on", &form).await;
    assert_eq!(r.status, 303, "{}", r.body);
    let mut b = Browser::default();
    let r = h.through(&mut b).await;
    assert!(
        r.status == 200 && !b.session.is_empty() && !r.body.contains("/oidc/code"),
        "{}",
        r.body
    );
    assert_eq!(h.get(&mut b, "/people").await.status, 200);
    assert!(h.log().contains("signed_in_no_code"));
    // She sees it in her other session, and in this one only what was not this one.
    let seen = h.get(&mut local, "/").await.body;
    assert!(
        seen.contains("Last sign-in without a code") && seen.contains("127.0.0.1"),
        "{seen}"
    );
    let list = h.get(&mut b, "/me").await.body;
    assert!(list.contains("Recent sign-ins without a code"), "{list}");
    let own = h.get(&mut b, "/").await.body;
    assert!(!own.contains("Last sign-in without a code"), "{own}");
    // Somebody else's account is as before.
    h.iam.is("s-1", "carl", &[VIEWER]);
    let mut carl = Browser::default();
    h.through(&mut carl).await;
    assert_eq!(h.get(&mut carl, "/people").await.status, 403);
    // Off needs nothing, and ends what began like that, here her own session.
    let r = h.post(&mut b, "/me/no-code/off", "").await;
    assert_eq!(r.status, 303);
    assert_eq!(h.get(&mut b, "/people").await.status, 303);
    assert_eq!(h.get(&mut local, "/people").await.status, 200);
    h.iam.is("s-bea", "bea", &[VIEWER]);
    assert!(h.through(&mut b).await.body.contains("/oidc/code"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_browser_there_is_not_enough_for_an_owner_without_the_code() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    let _bea = bea_without_code(&h).await;
    // At the edge: five minutes are recent, a little more is not. Nor is it if nothing is said.
    for (said, in_at_once) in [
        (json!(now() - 290), true),
        (json!(now() - 330), false),
        (Value::Null, false),
    ] {
        h.iam.mood(Mood::Says("auth_time", said));
        let mut b = Browser::default();
        let r = h.through(&mut b).await;
        assert_eq!(!b.session.is_empty(), in_at_once, "{}", r.body);
        if in_at_once {
            continue;
        }
        assert_eq!(r.status, 303);
        assert!(r.location.contains("prompt=login"), "{}", r.location);
        // The question may be taken out of the address on the way: only what is signed counts.
        let back = h.iam.signs_in(&r.location);
        let r = h.get(&mut b, &back).await;
        assert!(r.body.contains("/oidc/code") && b.session.is_empty());
        // Somebody who did prove it again is in.
        let mut b = Browser::default();
        let r = h.through(&mut b).await;
        h.iam.mood(Mood::Good);
        let back = h.iam.signs_in(&r.location);
        h.get(&mut b, &back).await;
        assert_eq!(h.get(&mut b, "/people").await.status, 200);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn coming_in_without_the_code_ends_with_what_it_rested_on() {
    for what in ["off and on", "disconnected", "turned off", "restarted"] {
        let mut h = Home::new(CALM).await;
        let mut ada = h.on(false).await;
        let mut bea = bea_without_code(&h).await;
        let mut b = Browser::default();
        h.through(&mut b).await;
        assert_eq!(h.get(&mut b, "/people").await.status, 200);
        match what {
            "off and on" => {
                // The same keys, accepted anew.
                let r = h.turn_on(&mut ada, 1, false).await;
                assert_eq!(r.status, 303, "{}", r.body);
            }
            "disconnected" => {
                let form = format!("name=Bea&{}", proof(&ada, 1));
                let r = h.post(&mut ada, "/people/again", &form).await;
                assert_eq!(r.status, 200, "{}", r.body);
            }
            "turned off" => {
                let r = h.post(&mut ada, "/people/no-code/off", "name=Bea").await;
                assert_eq!(r.status, 303, "{}", r.body);
                assert_eq!(h.get(&mut bea, "/people").await.status, 200);
            }
            _ => {
                // It is a decision, so it stays after a restart.
                h = h.restarted("nerofs");
                let mut b = Browser::default();
                h.through(&mut b).await;
                assert_eq!(h.get(&mut b, "/people").await.status, 200);
                continue;
            }
        }
        assert_eq!(h.get(&mut b, "/people").await.status, 303, "{what}");
        let mut b = Browser::default();
        h.through(&mut b).await;
        assert!(b.session.is_empty(), "{what}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_code_nothing_that_lasts_is_done_without_a_proof() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    let _bea = bea_without_code(&h).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    h.through(&mut Browser::default()).await;
    h.iam.is("s-bea", "bea", &[VIEWER]);
    let mut b = Browser::default();
    h.through(&mut b).await;
    assert_eq!(h.get(&mut b, "/people").await.status, 200);
    let state = || {
        ["accounts.json", "login.json", "aside.json"]
            .map(|f| std::fs::read(h.dir.path().join(f)).ok())
    };
    let before = state();
    for a in ACTIONS {
        let about = match a.path {
            "/people/sessions" => "Ada",
            "/people/invite" => "Dora",
            _ => "carl",
        };
        if !matches!(a.asks, Asks::Proof | Asks::ProofIfWeak) {
            continue;
        }
        let form = format!(
            "name={about}&role=person&uid=1001&sure=yes&same=yes&mark=x&new=another+long+one&again=another+long+one&dataset=family&alert=backup-unknown"
        );
        for proof in ["", "&password=wrong+wrong+wrong&code=000000"] {
            let r = h.post(&mut b, a.path, &format!("{form}{proof}")).await;
            // What is not set up here is a page that does not exist, or says so.
            let set_up = !matches!(a.path, "/record/open" | "/story/open" | "/permissions/open");
            assert!(
                !set_up || matches!(r.status, 400 | 403 | 409 | 429),
                "{}: {} {}",
                a.path,
                r.status,
                r.body
            );
        }
        assert!(state() == before, "{} changed something", a.path);
    }
    assert!(!h.log().contains("sessions_ended"));
    // What only takes away works.
    let r = h.post(&mut b, "/people/sessions", "name=carl").await;
    assert_eq!(r.status, 303, "{}", r.body);
    // What is not in the list does not exist.
    assert_eq!(h.post(&mut b, "/people/erase", "").await.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_allows_it_for_somebody_else_or_from_the_shared_sign_in() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(false).await;
    let bea = bea(&h).await;
    // Ada is not connected.
    let form = format!("name=Bea&{}", proof(&ada, 1));
    let r = h.post(&mut ada, "/me/no-code/on", &form).await;
    assert_eq!(r.status, 400, "{}", r.body);
    let mut b = Browser::default();
    h.through(&mut b).await;
    let r = h
        .post(&mut b, "/oidc/code", &format!("code={}", app(&bea.key, 1)))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = h.post(&mut b, "/me/no-code/on", "").await;
    assert_eq!(r.status, 403);
    let accounts = std::fs::read_to_string(h.dir.path().join("accounts.json")).unwrap();
    assert!(!accounts.contains("no_code"), "{accounts}");
    // Nor does it exist at the public door.
    let form = Some("");
    let r = h
        .send(
            &mut b,
            Arrival::Public,
            "nerofs.example.org",
            "/me/no-code/on",
            form,
        )
        .await;
    assert_ne!(r.status, 303, "{}", r.location);
}

#[tokio::test(flavor = "multi_thread")]
async fn whoever_loses_the_group_is_out_at_the_next_question() {
    let h = Home::new(EAGER).await;
    let mut ada = h.on(false).await;
    let mut b = Browser::default();
    h.iam.is("s-1", "carl", &[VIEWER]);
    h.through(&mut b).await;
    assert_eq!(h.get(&mut b, "/space").await.status, 200);
    // Another group, another role, at once.
    h.iam.is("s-1", "carl", &[PERSON]);
    assert_eq!(h.get(&mut b, "/space").await.status, 403);
    h.iam.is("s-1", "carl", &["nero_owners"]);
    let r = h.get(&mut b, "/me").await;
    assert_eq!((r.status, r.location.as_str()), (303, "/sign-in?to=%2Fme"));
    assert!(h.log().contains("shared_ended"));
    // The token that came with that answer is given back too.
    given_back(&h, 1).await;
    // The account is still there, for when they get the group back.
    assert!(h.get(&mut ada, "/people").await.body.contains("carl"));
    h.iam.is("s-1", "carl", &[VIEWER]);
    h.through(&mut b).await;
    assert_eq!(h.get(&mut b, "/space").await.status, 200);
    // Signed for somebody else: the session ends as well.
    h.iam.is("s-2", "dora", &[VIEWER]);
    assert_eq!(h.get(&mut b, "/me").await.status, 303);
}

#[tokio::test(flavor = "multi_thread")]
async fn many_requests_at_once_ask_one_after_the_other() {
    let h = Arc::new(Home::new(EAGER).await);
    let _ada = h.on(false).await;
    let mut b = Browser::default();
    h.iam.is("s-1", "carl", &[VIEWER]);
    h.through(&mut b).await;
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (h, mut b) = (Arc::clone(&h), b.clone());
        all.spawn(async move { h.get(&mut b, "/me").await.status });
    }
    // Some browsers go away in the middle: the new token must not get lost with them.
    for _ in 0..20 {
        let (h, mut b) = (Arc::clone(&h), b.clone());
        let gone = async move { h.get(&mut b, "/me").await.status };
        let _ = tokio::time::timeout(Duration::from_millis(3), gone).await;
    }
    while let Some(status) = all.join_next().await {
        assert_eq!(status.unwrap(), 200);
    }
    assert_eq!(h.get(&mut b, "/me").await.status, 200);
    assert_eq!(h.iam.theirs.lock().unwrap().refresh.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_forgiven_for_a_while_and_a_no_is_not() {
    for (pace, mood, stays) in [
        (EAGER, Mood::Answers(503, ""), true),
        (EAGER, Mood::Answers(401, "invalid_client"), true),
        (EAGER, Mood::Answers(400, "unauthorized_client"), true),
        (EAGER, Mood::OtherKey, true),
        (EAGER, Mood::Answers(400, "invalid_grant"), false),
        (EAGER, Mood::Says("aud", json!("neronet")), false),
        (STRICT, Mood::Answers(503, ""), false),
        (STRICT, Mood::OtherKey, false),
    ] {
        let h = Home::new(pace).await;
        let mut ada = h.on(false).await;
        let mut b = Browser::default();
        h.iam.is("s-1", "carl", &[VIEWER]);
        h.through(&mut b).await;
        h.iam.mood(mood);
        let r = h.get(&mut b, "/me").await;
        assert_eq!(r.status, if stays { 200 } else { 303 });
        h.iam.mood(Mood::Good);
        assert_eq!(h.get(&mut b, "/me").await.status, r.status);
        // In no case does somebody lose their account, or an owner with a password the way in.
        assert!(h.get(&mut ada, "/people").await.body.contains("carl"));
    }
}

/// Waits until so many tokens have come back, and lets no more come.
async fn given_back(h: &Home, n: usize) {
    for _ in 0..100 {
        if h.iam.theirs.lock().unwrap().given_back.len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let theirs = h.iam.theirs.lock().unwrap();
    assert_eq!(theirs.given_back.len(), n);
    assert!(theirs.refresh.is_empty(), "nothing is left that works");
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnecting_gives_the_tokens_back() {
    let h = Home::new(CALM).await;
    let _ada = h.on(true).await;
    let mut vera = h.local("Vera", Role::Viewer, None).await;
    h.iam.is("s-vera", "vera", &[VIEWER]);
    let form = proof(&vera, 0);
    let r = h.post(&mut vera, "/me/connect", &form).await;
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let back = h.iam.signs_in(&to);
    assert_eq!(h.get(&mut vera, &back).await.status, 200);
    // A new password does not end the connection, and that stands where it is changed.
    let page = h.get(&mut vera, "/me").await.body;
    assert!(page.contains("NeroID stays connected."), "{page}");
    // Connecting itself needs no token afterwards.
    given_back(&h, 1).await;
    let mut b = Browser::default();
    h.through(&mut b).await;
    assert_eq!(h.get(&mut b, "/me").await.status, 200);
    let form = proof(&vera, 1);
    let r = h.post(&mut vera, "/me/disconnect", &form).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(h.get(&mut b, "/me").await.location, "/sign-in?to=%2Fme");
    assert_eq!(h.get(&mut vera, "/me").await.status, 200, "her own goes on");
    given_back(&h, 2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_gives_the_token_back_and_turning_off_ends_everything() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(false).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    let mut b = Browser::default();
    h.through(&mut b).await;
    h.post(&mut b, "/sign-out", "").await;
    given_back(&h, 1).await;

    h.through(&mut b).await;
    assert_eq!(h.get(&mut b, "/me").await.status, 200);
    // What this does to a block at the shared sign-in stands before the button, not behind an "i".
    let page = h.get(&mut ada, "/people/shared").await.body;
    assert!(page.contains("Users without a NeroFS password will no longer be able to sign in."));
    assert!(page.contains("<p>Sessions opened that way end at once. Users with a NeroFS password can use it again, even if they are blocked there.</p>"));
    // Nor that a block there leaves the password for the files.
    assert!(page.contains("their file password still works"));
    let form = proof(&ada, 1);
    let r = h.post(&mut ada, "/people/shared/off", &form).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(h.get(&mut b, "/me").await.status, 303);
    assert_eq!(h.get(&mut ada, "/people").await.status, 200);
    assert!(!h.dir.path().join("login.json").exists());
    given_back(&h, 2).await;
    let page = h.get(&mut Browser::default(), "/sign-in").await;
    assert!(!page.body.contains("/oidc/start"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_door_to_the_internet_and_other_names_have_none_of_it() {
    let h = Home::new(CALM).await;
    let _ada = h.on(true).await;
    let before = h.iam.asked.load(Ordering::SeqCst);
    for path in [
        "/oidc/start",
        "/oidc/callback?state=a&code=b",
        "/people/shared",
    ] {
        let mut b = Browser::default();
        let host = "nerofs.example.org";
        let r = h.send(&mut b, Arrival::Public, host, path, None).await;
        assert_eq!(r.status, 403, "{path}");
        let r = h
            .send(&mut b, Arrival::Public, host, "/sign-in", None)
            .await;
        assert!(!r.body.contains("oidc") && !r.body.contains("NeroID"));
    }
    for path in ["/oidc/code", "/me/connect", "/people/shared/look"] {
        let mut b = Browser::default();
        let host = "nerofs.example.org";
        let r = h.send(&mut b, Arrival::Public, host, path, Some("")).await;
        assert_eq!(r.status, 403, "{path}");
    }
    // At another name of the house the browser first goes to the one that the shared sign-in knows.
    let home = Arrival::Home("127.0.0.1".parse::<IpAddr>().unwrap());
    let mut b = Browser::default();
    let r = h
        .send(&mut b, home, "127.0.0.1:9443", "/oidc/start", None)
        .await;
    assert_eq!(r.location, format!("https://{HOST}/oidc/start"));
    assert!(b.attempt.is_empty());
    assert_eq!(h.iam.asked.load(Ordering::SeqCst), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn new_keys_end_what_began_with_the_old_ones() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(false).await;
    let mut bea = h.local("Bea", Role::Owner, None).await;
    let mut vera = h.local("Vera", Role::Viewer, None).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    let mut carl = Browser::default();
    h.through(&mut carl).await;
    // Another choice about passwords with the same keys is no reason to sign anybody out.
    let r = h.turn_on(&mut bea, 0, true).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(h.get(&mut carl, "/me").await.status, 200);

    h.iam.theirs.lock().unwrap().key = pair();
    let page = h.post(&mut ada, "/people/shared/look", "").await.body;
    assert!(page.contains("have to sign in again"), "{page}");
    let r = h.turn_on(&mut ada, 1, true).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(h.get(&mut carl, "/me").await.location, "/sign-in?to=%2Fme");
    given_back(&h, 1).await;
    // Whoever came in with a password goes on, first of all the owner who did it.
    for b in [&mut ada, &mut bea, &mut vera] {
        assert_eq!(h.get(b, "/me").await.status, 200);
    }
    h.through(&mut carl).await;
    assert_eq!(h.get(&mut carl, "/me").await.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_file_turns_it_off_and_opens_nothing() {
    for damage in ["", "{\"issuer\":\"https", "null"] {
        let h = Home::new(CALM).await;
        let ada = h.on(false).await;
        let mut vera = h.local("Vera", Role::Viewer, None).await;
        h.iam.is("s-vera", "vera", &[VIEWER]);
        let form = proof(&vera, 0);
        let r = h.post(&mut vera, "/me/connect", &form).await;
        let to = r.body.split("content=\"0;url=").nth(1).unwrap();
        let to = to.split('"').next().unwrap().replace("&amp;", "&");
        let back = h.iam.signs_in(&to);
        assert_eq!(h.get(&mut vera, &back).await.status, 200);

        let file = h.dir.path().join("login.json");
        std::fs::write(&file, damage).unwrap();
        let h = h.restarted("nerofs");
        let mut nobody = Browser::default();
        let page = h.get(&mut nobody, "/sign-in").await;
        assert!(!page.body.contains("/oidc/start"), "{}", page.body);
        // An owner comes in and reads what is wrong.
        let mut b = Browser::default();
        let form = format!("name=Ada&{}", proof(&ada, 1));
        let r = h.post(&mut b, "/sign-in", &form).await;
        assert_eq!(r.status, 303, "{}", r.body);
        for path in ["/people", "/people/shared"] {
            let page = h.get(&mut b, path).await.body;
            assert!(page.contains("login.json"), "{page}");
        }
        // Whoever has to come in there still has to, and reads whom to ask.
        let form = format!("name=Vera&{}", proof(&vera, 1));
        let r = h.post(&mut Browser::default(), "/sign-in", &form).await;
        assert!(
            r.status == 403 && r.body.contains("Ask an owner"),
            "{}",
            r.body
        );
        h.post(&mut b, "/people/shared/look", "").await;
        assert_eq!(std::fs::read_to_string(&file).unwrap(), damage);

        // Only what an owner does ends it.
        let mut bea = h.local("Bea", Role::Owner, None).await;
        let r = h.turn_on(&mut bea, 0, false).await;
        assert_eq!(r.status, 303, "{}", r.body);
        let page = h.get(&mut bea, "/people/shared").await.body;
        assert!(!page.contains("login.json"), "{page}");
        h.through(&mut vera).await;
        assert_eq!(h.get(&mut vera, "/me").await.status, 200);
        let form = proof(&bea, 1);
        let r = h.post(&mut bea, "/people/shared/off", &form).await;
        assert_eq!(r.status, 303);
        assert!(!file.exists());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_log_says_that_it_was_turned_on_or_off_only_when_it_was() {
    let h = Home::new(CALM).await;
    let mut ada = h.local("Ada", Role::Owner, None).await;
    let new = h.dir.path().join("login.new");
    std::fs::create_dir(&new).unwrap();
    let r = h.turn_on(&mut ada, 0, false).await;
    assert_eq!(r.status, 500);
    assert!(!h.log().contains("shared_on"), "{}", h.log());
    std::fs::remove_dir(&new).unwrap();
    let r = h.turn_on(&mut ada, 1, false).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert!(h.log().contains("shared_on"));

    let mut bea = h.local("Bea", Role::Owner, None).await;
    let file = h.dir.path().join("login.json");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let form = proof(&bea, 0);
    let r = h.post(&mut bea, "/people/shared/off", &form).await;
    assert_eq!(r.status, 500);
    assert!(!h.log().contains("shared_off"), "{}", h.log());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_sees_that_the_log_did_not_take_what_was_done() {
    let h = Home::new(CALM).await;
    let mut ada = h.on(false).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    let mut carl = Browser::default();
    h.through(&mut carl).await;
    // Room for the entry about password and code, and for no other one.
    std::fs::create_dir(h.dir.path().join("log.old.jsonl")).unwrap();
    let log = std::fs::File::options()
        .append(true)
        .open(h.dir.path().join("log.jsonl"));
    log.unwrap().set_len(8 * 1024 * 1024).unwrap();
    let form = proof(&ada, 1);
    let r = h.post(&mut ada, "/people/shared/off", &form).await;
    assert_eq!(r.status, 500);
    assert!(
        r.body.contains("Done, but not recorded in the audit log"),
        "{}",
        r.body
    );
    // It was done, whole.
    assert!(!h.dir.path().join("login.json").exists());
    assert_eq!(h.get(&mut carl, "/me").await.location, "/sign-in?to=%2Fme");
    let page = h.get(&mut Browser::default(), "/sign-in").await.body;
    assert!(!page.contains("/oidc/start"));
}

/// The page that somebody asked for stays here while they are away: it may name a file.
#[tokio::test(flavor = "multi_thread")]
async fn whoever_comes_back_opens_the_page_that_was_asked_for_and_nobody_there_hears_of_it() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    h.iam.is("s-1", "carl", &[VIEWER]);
    let mut b = Browser::default();
    let asked = "/record?what=deleted&amp;days=7&amp;name=Tax";
    let start = async |b: &mut Browser| {
        let r = h.get(b, "/record?name=Tax").await;
        let page = h.get(b, &r.location).await.body;
        let to = page.split("href=\"/oidc/start?to=").nth(1).unwrap();
        let to = to.split('"').next().unwrap();
        let out = h.get(b, &format!("/oidc/start?to={to}")).await;
        assert!(out.location.starts_with("https://"), "{}", out.location);
        assert!(!out.location.contains("Tax") && !out.location.contains("record"));
        assert!(!b.attempt.contains("Tax"));
        h.iam.signs_in(&out.location)
    };
    let back = start(&mut b).await;
    assert!(!back.contains("Tax"));
    let r = h.get(&mut b, &back).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        r.body.contains(&format!("content=\"0;url={asked}\"")),
        "{}",
        r.body
    );
    assert!(!h.log().contains("Tax"));

    // It is still there after a no.
    h.iam.is("s-2", "eve", &[]);
    let mut b = Browser::default();
    let back = start(&mut b).await;
    let r = h.get(&mut b, &back).await;
    assert_eq!(r.status, 403);
    assert!(
        r.body.contains(&format!("name=\"to\" value=\"{asked}\"")),
        "{}",
        r.body
    );

    // Nothing leads elsewhere, also from here.
    h.iam.is("s-1", "carl", &[VIEWER]);
    for bad in [
        "%2F%2Fevil.example",
        "https%3A%2F%2Fevil.example",
        "%2F%5Cevil.example",
    ] {
        let mut b = Browser::default();
        let out = h.get(&mut b, &format!("/oidc/start?to={bad}")).await;
        let back = h.iam.signs_in(&out.location);
        let r = h.get(&mut b, &back).await;
        assert!(r.body.contains("content=\"0;url=/\""), "{bad} {}", r.body);
    }
    // From another name of ours the way goes on at the right one, with what was asked.
    let home = Arrival::Home("127.0.0.1".parse::<IpAddr>().unwrap());
    let r = h
        .send(
            &mut Browser::default(),
            home,
            "127.0.0.1",
            "/oidc/start?to=%2Fspace",
            None,
        )
        .await;
    assert_eq!(r.location, format!("https://{HOST}/oidc/start?to=%2Fspace"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_types_the_code_comes_to_the_page_that_was_asked_for() {
    let h = Home::new(CALM).await;
    let _ada = h.on(false).await;
    let mut bea = h.local("Bea", Role::Owner, None).await;
    h.iam.is("s-bea", "bea", &[VIEWER]);
    let form = proof(&bea, 0);
    let r = h.post(&mut bea, "/me/connect", &form).await;
    let to = r.body.split("content=\"0;url=").nth(1).unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let back = h.iam.signs_in(&to);
    assert_eq!(h.get(&mut bea, &back).await.status, 200);

    let mut b = Browser::default();
    let out = h.get(&mut b, "/oidc/start?to=%2Fpeople").await;
    let back = h.iam.signs_in(&out.location);
    let r = h.get(&mut b, &back).await;
    assert!(
        r.body.contains("href=\"/sign-in?to=%2Fpeople\""),
        "{}",
        r.body
    );
    let r = h.post(&mut b, "/oidc/code", "code=000000").await;
    assert_eq!(r.status, 403);
    // The form cannot change it.
    let form = format!("code={}&to=%2Fspace", app(&bea.key, 1));
    let r = h.post(&mut b, "/oidc/code", &form).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("content=\"0;url=/people\""), "{}", r.body);
}
