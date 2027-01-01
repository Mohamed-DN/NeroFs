// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The site as a browser meets it: who gets which page, and which forms count.
#![allow(clippy::unwrap_used, reason = "a failure is a failed test")]

use std::convert::Infallible;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use nerofs_api::{
    Bytes as Size, DatasetState, DatasetStatus, Overview, Quota, QuotaPage, Share, Space,
    SpaceName, Status, Subject,
};
use nerofs_console::auth::{Door, invitation};
use nerofs_console::config::Config;
use nerofs_console::model::Role;
use nerofs_console::source::Source;
use nerofs_console::store::leave_invitation;
use nerofs_console::web::{Arrival, Site, open_public, serve_public};
use tokio::net::UnixListener;

const HOST: &str = "nero.local:9470";
const PASSWORD: &str = "a+long%26enough%3Done";

/// What the second person uses when the disk with that number hangs.
const HANGS: u64 = 1;

/// What a server with two people says. A name in it tries to be HTML.
fn answer(path: &str, marco: u128) -> String {
    let quota = |uid, used| Quota {
        subject: Subject::User(uid),
        space_used: Size(used),
        space_limit: None,
        files_used: 3,
        files_limit: None,
        space_default: None,
        files_default: None,
    };
    if path.ends_with("/quotas") {
        let quotas = vec![
            quota(1000, 5_000_000_000),
            quota(1001, marco),
            quota(4300, 1000),
            quota(0, 1000),
            quota(4301, 1000),
        ];
        return serde_json::to_string(&QuotaPage { quotas, next: None }).unwrap();
    }
    let space = Some(Space {
        total_bytes: Size(100_000_000_000),
        available_bytes: Size(60_000_000_000),
    });
    let dataset = DatasetStatus {
        name: "family".into(),
        id: None,
        state: DatasetState::Writable,
        problems: vec![],
        space,
        quota_accounting: true,
        last_job: None,
        alerts: ["from-the-future", "audit-damaged"]
            .map(|code| nerofs_api::Alert {
                code: code.into(),
                severity: "warning".into(),
                since: 5,
                message: "<script>alert(1)</script>".into(),
                next_step: "\"><img src=x>".into(),
            })
            .to_vec(),
        key_copy: None,
        changes_watched: None,
    };
    let share = Share {
        name: "secretplans".into(),
        dataset: "family".into(),
        path: "/".into(),
        zones: vec![],
        root_squash: true,
        all_squash: false,
    };
    let status = Status {
        version: "1".into(),
        uptime_seconds: 1,
        datasets: vec![dataset],
        alerts_checked_at: Some(1),
    };
    serde_json::to_string(&Overview {
        status,
        places: vec![],
        shares: vec![share],
        spaces: vec![SpaceName {
            name: "bruno".into(),
            id: 4301,
            open: true,
        }]
        .into_iter()
        // An earlier one of the same name, of somebody else, and a new one without a file.
        .chain(
            [("bruno", 4298, false), ("carla", 4302, true)].map(|(name, id, open)| SpaceName {
                name: name.into(),
                id,
                open,
            }),
        )
        .collect(),
        backups: None,
    })
    .unwrap()
}

fn server(socket: &Path, marco: &Arc<AtomicU64>) {
    let marco = Arc::clone(marco);
    let listener = UnixListener::bind(socket).unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let marco = Arc::clone(&marco);
            let service = service_fn(move |r: Request<hyper::body::Incoming>| {
                let used = marco.load(Ordering::Relaxed);
                let hangs = used == HANGS && r.uri().path().ends_with("/quotas");
                let text = answer(r.uri().path(), used.into());
                async move {
                    if hangs {
                        std::future::pending::<()>().await;
                    }
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(text))))
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service),
            );
        }
    });
}

struct Home {
    site: Site,
    dir: tempfile::TempDir,
    /// What the second person uses.
    marco: Arc<AtomicU64>,
    /// The key in the app of whoever came last.
    key: Mutex<String>,
}

struct Got {
    status: u16,
    body: String,
    location: String,
    cookie: Option<String>,
    headers: hyper::HeaderMap,
}

impl Home {
    fn new(with_server: bool) -> Self {
        Self::with(with_server, false)
    }

    /// `past`: the console knows the sockets for old versions and for the record of who changed what.
    fn with(with_server: bool, past: bool) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let socket = dir.path().join("view.sock");
        let marco = Arc::new(AtomicU64::new(7_000_000_000));
        if with_server {
            server(&socket, &marco);
        }
        let versions = if past {
            format!(
                "versions = {:?}\naudit = {:?}\n",
                dir.path().join("versions.sock"),
                dir.path().join("audit.sock")
            )
        } else {
            String::new()
        };
        let text = format!(
            "listen = \"127.0.0.1:0\"\nhosts = [\"nero.local\"]\nnetworks = [\"127.0.0.0/8\"]\ntime_zone = \"UTC\"\nserver = {socket:?}\nstate_dir = {:?}\n{versions}[public]\nhost = \"nerofs.example.org\"\n[names]\n1000 = \"Anna\"\n1001 = \"Marco\"\n",
            dir.path()
        );
        let config = Config::parse(&text).unwrap();
        let source = Source::open(
            &socket,
            "nero".into(),
            config.names.clone(),
            config.zone.clone(),
            dir.path(),
        )
        .unwrap();
        Self {
            site: Site::new(config, Door::open(dir.path()).unwrap(), source),
            dir,
            marco,
            key: Mutex::default(),
        }
    }

    async fn send(&self, request: Request<Full<Bytes>>) -> Got {
        let home = "127.0.0.1".parse::<IpAddr>().unwrap();
        self.arrive(Arrival::Home(home), request).await
    }

    async fn arrive(&self, arrival: Arrival, request: Request<Full<Bytes>>) -> Got {
        let r = self.site.answer(arrival, request).await;
        let (head, body) = r.into_parts();
        let text = |name: &str| {
            head.headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        Got {
            status: head.status.as_u16(),
            body: String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned(),
            location: text("location").unwrap_or_default(),
            cookie: text("set-cookie"),
            headers: head.headers,
        }
    }

    async fn get(&self, path: &str, token: &str) -> Got {
        let r = Request::get(path)
            .header("host", HOST)
            .header("cookie", format!("__Host-nerofs={token}"));
        self.send(r.body(Full::default()).unwrap()).await
    }

    async fn post(&self, path: &str, token: &str, form: &str) -> Got {
        let r = Request::post(path)
            .header("host", HOST)
            .header("cookie", format!("__Host-nerofs={token}"))
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/x-www-form-urlencoded");
        self.send(r.body(Full::from(form.to_owned())).unwrap())
            .await
    }

    /// Uses an invitation in the browser, as a person does, with an app that knows the standard.
    async fn come(&self, code: &str) -> String {
        let page = self
            .post("/welcome", "", &format!("invitation={code}"))
            .await;
        assert_eq!(page.status, 200, "{}", page.body);
        let key = page
            .body
            .split("Enter this key in the app:")
            .nth(1)
            .unwrap();
        let key = key
            .split("<code>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap();
        *self.key.lock().unwrap() = key.to_owned();
        let six = app(key, -1);
        let came = self
            .post(
                "/join",
                "",
                &format!("invitation={code}&password={PASSWORD}&code={six}&name=x"),
            )
            .await;
        assert_eq!(
            (came.status, came.location.as_str()),
            (303, "/"),
            "{}",
            came.body
        );
        token(&came)
    }

    async fn owner(&self) -> String {
        self.invited("Ada", Role::Owner, None).await
    }

    /// Somebody whom the command on the server invited.
    async fn invited(&self, name: &str, role: Role, uid: Option<u32>) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (code, i) = invitation(name, role, uid, i64::try_from(now).unwrap()).unwrap();
        leave_invitation(self.dir.path(), &i).unwrap();
        self.come(&code).await
    }

    /// Password and code of whoever came last. They came with the code before the one of now, so there are two:
    /// `ahead` 0 and 1.
    fn proof(&self, ahead: i64) -> String {
        let key = self.key.lock().unwrap();
        format!("password={PASSWORD}&code={}", app(&key, ahead))
    }
}

fn token(g: &Got) -> String {
    let c = g.cookie.as_ref().unwrap();
    assert!(
        c.ends_with("; Path=/; Secure; HttpOnly; SameSite=Strict"),
        "{c}"
    );
    c.strip_prefix("__Host-nerofs=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// An authenticator app (RFC 6238), written apart from the code under test.
/// `ahead`: how many codes after the one of now.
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let mac = aws_lc_rs::hmac::sign(
        &key,
        &(now / 30).checked_add_signed(ahead).unwrap().to_be_bytes(),
    );
    let at = usize::from(mac.as_ref()[19] & 15);
    let four = u32::from_be_bytes(mac.as_ref()[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", four % 1_000_000)
}

#[tokio::test(flavor = "multi_thread")]
async fn each_role_sees_its_pages_and_no_more() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let sure = format!("name=Vera&sure=yes&{}", h.proof(0));
    let vera = h.invited("Vera", Role::Viewer, None).await;
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    // Owner, viewer, person, nobody.
    for (path, want) in [
        ("/", [200, 200, 200, 303]),
        ("/space", [200, 200, 403, 303]),
        ("/shares", [200, 200, 403, 303]),
        ("/copies", [200, 200, 403, 303]),
        ("/people", [200, 403, 403, 303]),
        ("/people/invite", [200, 403, 403, 303]),
        ("/person?name=Anna", [200, 403, 403, 303]),
        ("/me", [200, 200, 200, 303]),
        ("/pulse", [200, 200, 200, 403]),
        ("/nothing", [404, 404, 404, 303]),
    ] {
        for (token, want) in [&ada, &vera, &anna, "nobody"].into_iter().zip(want) {
            let got = h.get(path, token).await;
            assert_eq!(got.status, want, "{path} {}", got.body);
        }
    }
    let own = h.get("/", &anna).await.body;
    assert!(
        own.contains("5\u{a0}GB")
            && !own.contains("7\u{a0}GB")
            && !own.contains("Marco")
            && !own.contains("secretplans"),
        "{own}"
    );
    for path in [
        "/people/invite",
        "/people/cancel",
        "/people/role",
        "/people/sessions",
        "/people/remove",
        "/people/again",
    ] {
        for token in [&vera, &anna] {
            let got = h
                .post(path, token, "name=Ada&role=owner&uid=&sure=yes")
                .await;
            assert_eq!(got.status, 403, "{path}");
        }
        assert_eq!(
            h.post(path, "nobody", "name=Ada&role=owner&uid=&sure=yes")
                .await
                .location,
            "/sign-in?not-done"
        );
    }
    // Whoever sent it hears that it was not done; whoever wanted to go out has nothing to do again.
    let said = h.get("/sign-in?not-done", "").await.body;
    assert!(said.contains("Not done: your session expired."), "{said}");
    assert!(!h.get("/sign-in", "").await.body.contains("Not done"));
    for path in ["/sign-out", "/me/sessions"] {
        assert_eq!(h.post(path, "nobody", "").await.location, "/sign-in");
    }
    // The only owner stays one, and says why.
    let got = h.post("/people/remove", &ada, "name=Ada&sure=yes").await;
    assert!(
        got.status == 409 && got.body.contains("the only owner"),
        "{}",
        got.body
    );
    // The role that has no use yet cannot be given.
    assert_eq!(
        h.post("/people/role", &ada, "name=Vera&role=operator&uid=")
            .await
            .status,
        400
    );
    // Whoever goes is out at once.
    assert_eq!(
        h.post("/people/remove", &ada, &sure).await.location,
        "/people"
    );
    assert_eq!(h.get("/", &vera).await.location, "/sign-in");
    let out = h.post("/sign-out", &anna, "").await;
    assert!(out.cookie.unwrap().contains("Max-Age=0"));
    assert_eq!(h.get("/", &anna).await.location, "/sign-in");
}

/// Somebody finds the browser of an owner open.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_alone_decides_nothing_about_people() {
    let h = Home::new(true);
    let vera = h.invited("Vera", Role::Viewer, None).await;
    let ada = h.owner().await;
    let wrong = "&password=wrong&code=000000";
    {
        for (path, form) in [
            ("/people/invite", "name=Eve&role=viewer&uid="),
            ("/people/role", "name=Vera&role=person&uid=1000"),
            ("/people/again", "name=Vera"),
        ] {
            let got = h.post(path, &ada, &format!("{form}{wrong}")).await;
            assert_eq!(got.status, 403, "{path} {}", got.body);
            assert!(
                got.body.contains("Incorrect password or verification code"),
                "{}",
                got.body
            );
        }
        // Nothing at all is as good as something wrong.
        let got = h.post("/people/remove", &ada, "name=Vera&sure=yes").await;
        assert_eq!(got.status, 403, "{}", got.body);
    }
    let people = h.get("/people", &ada).await.body;
    assert!(!people.contains("Eve") && people.contains("Vera"));
    assert_eq!(h.get("/space", &vera).await.status, 200, "still a viewer");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_invites_with_a_fresh_code_and_a_mistake_costs_none() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let proof = h.proof(0);
    // The name is taken, the number is missing: the code is still good afterwards, and what was typed is still there.
    for (form, status) in [
        ("name=ADA&role=viewer&uid=", 409),
        ("name=Anna&role=person&uid=", 400),
    ] {
        let form = format!("{form}&{proof}");
        let got = h.post("/people/invite", &ada, &form).await;
        assert_eq!(got.status, status, "{}", got.body);
        let name = form.split(['=', '&']).nth(1).unwrap();
        assert!(got.body.contains(&format!("value=\"{name}\"")));
        assert!(!got.body.contains("long&amp;enough"), "never the password");
    }
    let form = format!("name=Anna&role=person&uid=1000&{proof}");
    let got = h.post("/people/invite", &ada, &form).await;
    assert_eq!(got.status, 200, "{}", got.body);
    let code = got.body.split("class=\"big\">").nth(1).unwrap();
    let code = code.split('<').next().unwrap().to_owned();
    // The same code again does nothing.
    let form = format!("name=Eve&role=viewer&uid=&{proof}");
    assert_eq!(h.post("/people/invite", &ada, &form).await.status, 403);
    let form = format!("name=Anna&role=viewer&uid=&{}", h.proof(1));
    let anna = h.come(&code).await;
    assert_eq!(h.get("/space", &anna).await.status, 403);
    let got = h.post("/people/role", &ada, &form).await;
    assert_eq!(got.status, 303, "{}", got.body);
}

/// Somebody lost their phone.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_access_replaces_password_and_app_and_nothing_else() {
    let h = Home::new(true);
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    let old = h.proof(0);
    let ada = h.owner().await;
    // Not for oneself, and that costs no code.
    let form = format!("name=ADA&{}", h.proof(0));
    let got = h.post("/people/again", &ada, &form).await;
    assert!(
        got.status == 403 && got.body.contains("another owner"),
        "{}",
        got.body
    );
    let page = h.get("/person?name=Ada", &ada).await.body;
    assert!(!page.contains("/people/again"), "{page}");
    let form = format!("name=anna&{}", h.proof(0));
    let got = h.post("/people/again", &ada, &form).await;
    assert_eq!(got.status, 200, "{}", got.body);
    let code = got.body.split("class=\"big\">").nth(1).unwrap();
    let code = code.split('<').next().unwrap().to_owned();
    // Whoever has the lost phone is out at once.
    assert_eq!(h.get("/", &anna).await.location, "/sign-in");
    let page = h.get("/people", &ada).await.body;
    assert!(page.contains("reset code not used"), "{page}");
    // The lost phone knows the password and has the app, and does not come back while the code waits.
    let got = h.post("/sign-in", "", &format!("name=Anna&{old}")).await;
    assert_eq!(got.status, 403, "the lost phone");
    let again = h.come(&code).await;
    let page = h.get("/", &again).await.body;
    assert!(page.contains("5\u{a0}GB"), "still their space: {page}");
    let got = h.post("/sign-in", "", &format!("name=Anna&{old}")).await;
    assert_eq!(got.status, 403, "nor afterwards");
    let got = h.post("/welcome", "", &format!("invitation={code}")).await;
    assert_eq!(got.status, 403, "it works once");
}

/// People come with a name, not with a number.
#[tokio::test(flavor = "multi_thread")]
async fn a_space_is_chosen_by_name() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let page = h.get("/people/invite", &ada).await.body;
    assert!(
        page.contains("value=\"1000\">Anna (1000)") && page.contains("value=\"1001\">Marco"),
        "{page}"
    );
    assert!(
        page.contains("value=\"4300\">4300<"),
        "nobody gave it a name: {page}"
    );
    assert!(
        !page.contains("value=\"0\""),
        "the server has no space: {page}"
    );
    // The one that is closed is known as such and stands last: its files are somebody else's.
    let at = |text: &str| page.find(text).unwrap();
    assert!(at("value=\"4301\">bruno (4301)<") < at("value=\"4298\">bruno (4298), closed<"));
    assert!(at("value=\"4302\">carla (4302)<") < at("(4298), closed<"));
    // Whoever has it here gives it one, for owners only, and nobody chooses it twice without seeing that.
    let vera = h.invited("Vera", Role::Viewer, None).await;
    let _leo = h.invited("Leo", Role::Person, Some(4300)).await;
    let _mia = h.invited("Mia", Role::Person, Some(4300)).await;
    let page = h.get("/people/invite", &ada).await.body;
    assert!(
        page.contains("(4300), already assigned to Leo, Mia"),
        "{page}"
    );
    let page = h.get("/person?name=Leo", &ada).await.body;
    assert!(page.contains("Space shared with Mia"), "{page}");
    assert!(!page.contains("shared with Leo"));
    assert!(h.get("/space", &ada).await.body.contains("Leo, Mia"));
    let page = h.get("/space", &vera).await.body;
    assert!(page.contains("4300") && !page.contains("Leo"));
    // A space has the name that the server gives it.
    assert!(page.contains("bruno") && !page.contains("4301"), "{page}");
    // Somebody who is not in the list, and a mistake elsewhere: the number is still there.
    let form = "name=Eva&role=person&uid=1000&other=4242&password=x&code=1";
    let got = h.post("/people/invite", &ada, form).await;
    assert!(
        got.status == 403 && got.body.contains("value=\"4242\""),
        "{}",
        got.body
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_is_changed_with_the_old_one_and_a_code() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let form = format!("name=Ada&{}", h.proof(0));
    let other = token(&h.post("/sign-in", "", &form).await);
    assert_eq!(h.get("/", &other).await.status, 200);
    let six = app(&h.key.lock().unwrap(), 1);
    let new = "copper+river+lantern+oats";
    for (form, status, says) in [
        (
            format!("password={PASSWORD}&code={six}&new={new}&again={new}x"),
            400,
            "don't match",
        ),
        (
            format!("password={PASSWORD}&code={six}&new=password2026&again=password2026"),
            400,
            "too common",
        ),
        (
            format!("password={PASSWORD}&code={six}&new=short&again=short"),
            400,
            "at least 12",
        ),
        (
            format!("password=wrong&code={six}&new={new}&again={new}"),
            403,
            "Incorrect password or verification code",
        ),
    ] {
        let got = h.post("/me/password", &ada, &form).await;
        assert_eq!(got.status, status, "{}", got.body);
        assert!(got.body.contains(says), "{}", got.body);
    }
    assert_eq!(h.get("/", &other).await.status, 200, "nothing changed yet");
    let form = format!("password={PASSWORD}&code={six}&new={new}&again={new}");
    let got = h.post("/me/password", &ada, &form).await;
    assert_eq!(got.status, 200, "{}", got.body);
    assert_eq!(h.get("/", &ada).await.status, 200, "this one goes on");
    assert_eq!(h.get("/", &other).await.location, "/sign-in");
    let people = h.get("/people", &ada).await.body;
    assert!(people.contains("password") && !people.contains("copper"));
    let kept = std::fs::read_to_string(h.dir.path().join("log.jsonl")).unwrap();
    assert!(kept.contains("new_password") && !kept.contains("copper"));
    // Each code of this minute is used, so only a new reading of the account shows which password counts.
    let Home { site, dir, .. } = h;
    drop(site);
    let door = Door::open(dir.path());
    assert!(door.is_ok(), "a restart finds the account again");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_server_says_is_text_and_every_page_is_closed() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let page = h.get("/", &ada).await;
    assert!(
        page.body.contains("&lt;script&gt;alert(1)")
            && !page.body.contains("<script>alert")
            && !page.body.contains("<img"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("style="), "the policy forbids it");
    for path in ["/", "/sign-in", "/assets/console.css", "/nothing"] {
        let r = h.get(path, &ada).await.headers;
        let policy = r["content-security-policy"].to_str().unwrap();
        assert!(
            policy.starts_with("default-src 'none'")
                && policy.contains("frame-ancestors 'none'")
                && !policy.contains("unsafe")
        );
        assert_eq!(r["x-content-type-options"], "nosniff");
        assert_eq!(r["x-nero-console"], "1");
        // With `no-referrer` a browser sends `Origin: null`, and no form would ever be accepted.
        assert_eq!(r["referrer-policy"], "same-origin");
        assert_eq!(
            r["cache-control"] == "no-store, no-transform",
            !path.starts_with("/assets")
        );
    }
    let away = h.get("/", "").await;
    assert_eq!(
        (away.status, &away.headers["x-nero-console"]),
        (303, &"1".parse().unwrap()),
        "NeroNet knows a console before anybody signs in"
    );
    let person = h.get("/person?name=%3Cb%3E", &ada).await;
    assert!(person.status == 404 && !person.body.contains("<b>"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dataset_without_a_backup_is_never_passed_over() {
    let h = Home::new(true);
    let ada = h.owner().await;
    // The server of this test says nothing about backups.
    let page = h.get("/", &ada).await.body;
    assert!(page.contains("No backup detected"), "{page}");
    let page = h.get("/copies", &ada).await.body;
    assert!(
        page.contains("No verified backup") && !page.contains("on time"),
        "{page}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn colours_are_chosen_from_a_list() {
    let h = Home::new(true);
    let ada = h.owner().await;
    for (sent, kept) in [
        ("dark", "dark"),
        ("light", "light"),
        ("%22%3E%3Cb%3E%0D%0Ax", "device"),
    ] {
        let got = h.post("/me/colours", &ada, &format!("theme={sent}")).await;
        let cookie = got.cookie.unwrap();
        assert!(
            cookie.starts_with(&format!("__Host-nerofs-theme={kept}; ")),
            "{cookie}"
        );
        let page = h
            .get("/me", &format!("{ada}; __Host-nerofs-theme={kept}"))
            .await;
        assert!(page.status == 200 && page.body.contains(&format!("data-theme=\"{kept}\"")));
    }
    assert_eq!(
        h.post("/me/colours", "nobody", "theme=dark").await.location,
        "/sign-in?not-done"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_is_not_for_us_or_not_from_us_is_refused() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let request = |method: &str, uri: &str, headers: &[(&str, &str)]| {
        let mut r = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", format!("__Host-nerofs={ada}"));
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.body(Full::from("name=Eve&role=owner&uid=")).unwrap()
    };
    let form = ("content-type", "application/x-www-form-urlencoded");
    for (r, want) in [
        (request("GET", "/", &[("host", "evil.example")]), 421),
        (request("GET", "/", &[]), 421),
        (
            request("GET", "/", &[("host", HOST), ("host", "evil.example")]),
            421,
        ),
        (
            request("GET", "http://nero.local:9470/", &[("host", HOST)]),
            421,
        ),
        (request("DELETE", "/", &[("host", HOST)]), 405),
        (
            request("POST", "/people/invite", &[("host", HOST), form]),
            403,
        ),
        (
            request(
                "POST",
                "/people/invite",
                &[("host", HOST), form, ("sec-fetch-site", "cross-site")],
            ),
            403,
        ),
        (
            request(
                "POST",
                "/people/invite",
                &[("host", HOST), form, ("origin", "https://evil.example")],
            ),
            403,
        ),
        (
            request(
                "POST",
                "/people/invite",
                &[
                    ("host", HOST),
                    ("content-type", "text/plain"),
                    ("sec-fetch-site", "same-origin"),
                ],
            ),
            400,
        ),
    ] {
        assert_eq!(h.send(r).await.status, want);
    }
    assert_eq!(
        h.post("/people/invite", &ada, &"x".repeat(9000))
            .await
            .status,
        400
    );
    assert!(!h.get("/people", &ada).await.body.contains("Eve"));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_server_people_still_come_in_and_nothing_old_is_shown() {
    let h = Home::new(false);
    let first = h.get("/sign-in", "").await.body;
    assert!(
        first.contains(
            "<span class=\"w\">nerofs-console</span> invite <span class=\"w\">--role</span> owner"
        ),
        "{first}"
    );
    let ada = h.owner().await;
    assert!(
        !h.get("/sign-in", "")
            .await
            .body
            .contains("invite <span class=\"w\">--role</span> owner")
    );
    let page = h.get("/", &ada).await;
    assert!(
        page.status == 502 && page.body.contains("isn't responding"),
        "{}",
        page.body
    );
    assert_eq!(h.get("/pulse", &ada).await.status, 502);
    assert_eq!(h.get("/people", &ada).await.status, 200);
    let wrong = h
        .post("/sign-in", "", "name=Ada&password=wrong&code=1")
        .await;
    assert!(wrong.status == 403 && wrong.cookie.is_none() && !wrong.body.contains("value=\"wrong"));
}

/// Else every open page would load itself again and again, and tell somebody what others do.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_page_loads_again_only_for_what_it_shows() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    let both = async || {
        (
            h.get("/pulse", &ada).await.body,
            h.get("/pulse", &anna).await.body,
        )
    };
    let before = both().await;
    // Longer than an answer of the server is kept.
    tokio::time::sleep(Duration::from_millis(5100)).await;
    assert_eq!(both().await, before, "nothing happened");
    h.marco.store(8_000_000_000, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(5100)).await;
    let after = both().await;
    assert_ne!(after.0, before.0);
    assert_eq!(after.1, before.1, "somebody else's files");
}

/// The alert about the disk is on the page when it is needed.
#[tokio::test(flavor = "multi_thread")]
async fn a_disk_that_hangs_does_not_hide_the_alerts() {
    let h = Home::new(true);
    let ada = h.owner().await;
    h.marco.store(HANGS, Ordering::Relaxed);
    let page = h.get("/", &ada).await;
    assert!(
        page.status == 200 && page.body.contains("&lt;script&gt;alert(1)"),
        "{}",
        page.body
    );
    let page = h.get("/space", &ada).await.body;
    assert!(page.contains("Usage per user isn't available"), "{page}");
}

const NAME: &str = "nerofs.example.org";

#[tokio::test(flavor = "multi_thread")]
async fn the_public_door_knows_who_visits_and_gives_nobody_new_rights() {
    let h = Home::new(true);
    let at_home = h.owner().await;
    let key = h.key.lock().unwrap().clone();
    let ask =
        async |method: &str, path: &str, token: &str, headers: &[(&str, &str)], form: &str| {
            let mut r = Request::builder()
                .method(method)
                .uri(path)
                .header("cookie", format!("__Host-nerofs={token}"))
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded");
            for (k, v) in headers {
                r = r.header(*k, *v);
            }
            let r = r.body(Full::from(form.to_owned())).unwrap();
            h.arrive(Arrival::Public, r).await
        };
    let visitor = ("cf-connecting-ip", "203.0.113.7");
    let gate = ("cf-access-jwt-assertion", "x");
    let good = [("host", NAME), visitor, gate];
    // A session works only at the door where it began.
    let got = ask("GET", "/", &at_home, &good, "").await;
    assert_eq!(got.location, "/sign-in");
    // Somebody knows the password and guesses codes, each time from another address.
    for n in 1..=5 {
        let from = format!("198.51.100.{n}");
        let headers = [("host", NAME), gate, ("cf-connecting-ip", &from)];
        let form = format!("name=Ada&password={PASSWORD}&code=1");
        let got = ask("POST", "/sign-in", "", &headers, &form).await;
        assert_eq!(got.status, 403);
    }
    let six = app(&key, 1);
    let form = format!("name=Ada&password={PASSWORD}&code={six}");
    let got = ask("POST", "/sign-in", "", &good, &form).await;
    // Ada comes in and hears of it before anything else.
    assert_eq!(got.status, 200);
    assert!(got.body.contains("Password may be compromised"));
    let ada = token(&got);
    assert_eq!(h.get("/", &ada).await.location, "/sign-in");
    assert_eq!(ask("GET", "/", &ada, &good, "").await.status, 200);
    // Each name has one door, and the visitor is named once.
    for (headers, want) in [
        (vec![("host", HOST), visitor], 421),
        (vec![("host", "nerofs.example.org:443"), visitor], 421),
        (vec![("host", NAME)], 403),
        // A gate that was forgotten lets nobody in, not even the owner.
        (vec![("host", NAME), visitor], 403),
        (vec![("host", NAME), visitor, (gate.0, "")], 403),
        (vec![("host", NAME), visitor, gate, gate], 403),
        (vec![("host", NAME), gate, visitor, visitor], 403),
        (
            vec![
                ("host", NAME),
                gate,
                ("cf-connecting-ip", "1.2.3.4, 5.6.7.8"),
            ],
            403,
        ),
        (vec![("host", NAME), gate, ("cf-connecting-ip", "")], 403),
        (
            vec![("host", NAME), gate, ("x-forwarded-for", "1.2.3.4")],
            403,
        ),
    ] {
        assert_eq!(
            ask("GET", "/", &ada, &headers, "").await.status,
            want,
            "{headers:?}"
        );
    }
    let r = Request::get("/").header("host", HOST);
    let r = r
        .header(visitor.0, visitor.1)
        .body(Full::default())
        .unwrap();
    assert_eq!(h.send(r).await.status, 403, "a tunnel to the wrong door");
    let r = Request::get("/").header("host", NAME);
    assert_eq!(h.send(r.body(Full::default()).unwrap()).await.status, 421);

    // An owner from outside looks and closes, and lets nobody in.
    let bob = "name=Bob&role=owner&uid=";
    for path in [
        "/people/invite",
        "/people/role",
        "/people/remove",
        "/people/again",
        "/me/password",
        "/welcome",
        "/join",
        "/record/open",
        "/permissions/open",
        "/story/open",
    ] {
        let got = ask("POST", path, &ada, &good, bob).await;
        assert!(
            got.status == 403 && got.body.contains("Available only at home"),
            "{path}"
        );
    }
    for path in [
        "/people/invite",
        "/welcome",
        "/record",
        "/permissions",
        "/story",
    ] {
        assert_eq!(
            ask("GET", path, &ada, &good, "").await.status,
            403,
            "{path}"
        );
    }
    let vera = h.invited("Vera", Role::Viewer, None).await;
    assert_eq!(
        ask("POST", "/people/sessions", &ada, &good, "name=Vera")
            .await
            .location,
        "/people"
    );
    assert_eq!(h.get("/", &vera).await.location, "/sign-in");

    // The brake holds up one visitor, not the others, and the log knows the address.
    let wrong = "name=Ada&password=wrong&code=1";
    for _ in 0..5 {
        assert_eq!(ask("POST", "/sign-in", "", &good, wrong).await.status, 403);
    }
    assert_eq!(ask("POST", "/sign-in", "", &good, wrong).await.status, 429);
    let other = [("host", NAME), gate, ("cf-connecting-ip", "2001:db8::1")];
    assert_eq!(ask("POST", "/sign-in", "", &other, wrong).await.status, 403);
    assert_eq!(h.post("/sign-in", "", wrong).await.status, 403);
    assert!(
        h.get("/people", &at_home)
            .await
            .body
            .contains("203.0.113.7")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn from_the_internet_nobody_learns_that_there_is_no_owner_yet() {
    let h = Home::new(true);
    assert!(
        h.get("/sign-in", "")
            .await
            .body
            .contains("<span class=\"w\">--role</span> owner")
    );
    let r = Request::get("/sign-in").header("host", NAME);
    let r = r.header("cf-connecting-ip", "203.0.113.7");
    let r = r.header("cf-access-jwt-assertion", "x");
    let got = h
        .arrive(Arrival::Public, r.body(Full::default()).unwrap())
        .await;
    assert!(got.status == 200 && !got.body.contains("<span class=\"w\">--role</span> owner"));
    // Nor how the machine is called.
    let name = "p class=\"name\"";
    assert!(!got.body.contains(name) && h.get("/sign-in", "").await.body.contains(name));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_socket_of_the_tunnel_is_closed_to_others() {
    use std::io::{Read, Write};
    let h = Home::new(true);
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("console.sock");
    let mode =
        |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m)).unwrap();
    for open in [0o755, 0o770, 0o751] {
        mode(open);
        assert!(open_public(&socket).is_err(), "{open:o}");
    }
    mode(0o750);
    drop(open_public(&socket).unwrap());
    // What an earlier run left is no reason to stop; a running page or another file is.
    let listener = open_public(&socket).unwrap();
    assert!(open_public(&socket).is_err());
    std::fs::write(dir.path().join("file"), "x").unwrap();
    assert!(open_public(&dir.path().join("file")).is_err());
    let rights = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(rights & 0o777, 0o660);
    let Home { site, .. } = h;
    tokio::spawn(serve_public(Arc::new(site), listener));
    for _ in 0..200 {
        let mut s = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        let ask = format!(
            "GET /sign-in HTTP/1.1\r\nHost: {NAME}\r\nCF-Connecting-IP: 203.0.113.7\r\nCf-Access-Jwt-Assertion: x\r\n\r\n"
        );
        s.write_all(ask.as_bytes()).unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    }
    // One visitor who sends forms slowly does not hold every place.
    let ask = |from: &str| {
        let mut s = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        write!(
            s,
            "GET /sign-in HTTP/1.1\r\nHost: {NAME}\r\nCF-Connecting-IP: {from}\r\nCf-Access-Jwt-Assertion: x\r\n\r\n"
        )
        .unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        text
    };
    // More than the 16 places, because a question below may take one before the last of them does.
    let slow: Vec<_> = (0..32)
        .map(|_| {
            let mut s = std::os::unix::net::UnixStream::connect(&socket).unwrap();
            write!(s, "POST /sign-in HTTP/1.1\r\nHost: {NAME}\r\nOrigin: https://{NAME}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\nCF-Connecting-IP: 203.0.113.8\r\nCf-Access-Jwt-Assertion: x\r\n\r\n").unwrap();
            s
        })
        .collect();
    let began = std::time::Instant::now();
    while !ask("203.0.113.8").starts_with("HTTP/1.1 429") {
        assert!(
            began.elapsed().as_secs() < 5,
            "one visitor takes all places"
        );
    }
    let other = ask("203.0.113.9");
    assert!(other.starts_with("HTTP/1.1 200"), "{other}");
    assert!(other.contains("strict-transport-security: max-age="));
    drop(slow);
}

/// What came to the socket for old versions: method, address, body.
type Asked = Arc<Mutex<Vec<String>>>;

const DAYS: &str =
    r#"{"days":[{"id":"3","taken_at":1700000000},{"id":"4","taken_at":1700003600}]}"#;

/// A server that keeps old versions for Anna (1000), and for Marco (1001) in one place of two.
fn past_answer(address: &str) -> (u16, String) {
    let error = |status, code: &str, message: &str| {
        let e = format!(
            r#"{{"error":{{"code":"{code}","message":"{message}","next_step":"Try again in 12 minutes.","request_id":"r"}}}}"#
        );
        (status, e)
    };
    let file = |name: &str, kind: &str| {
        format!(r#"{{"name":"{name}","kind":"{kind}","size":"1500","changed_at":1690000000}}"#)
    };
    let text = match address {
        "GET /v1/my" => r#"{"shares":[{"name":"space-1","identity":1000,"keeps_versions":true},{"name":"space-2","identity":1001,"keeps_versions":true},{"name":"old disk","identity":1001,"keeps_versions":false}]}"#.to_owned(),
        "GET /v1/my/space-1/days" | "GET /v1/my/space-2/days" => DAYS.to_owned(),
        // Empty, and still not the end.
        "GET /v1/my/space-1/days/4/folder?path=/&limit=1000" => r#"{"entries":[],"next":"77"}"#.to_owned(),
        "GET /v1/my/space-1/days/4/folder?path=/&limit=1000&after=77" => format!(
            r#"{{"entries":[{},{},{},{}],"next":null}}"#,
            file("%3Cscript%3E%FF.txt", "file"),
            file("citt%C3%A0", "folder"),
            file("..", "folder"),
            file("a%2Fb", "file"),
        ),
        "GET /v1/my/space-1/story?path=/" => return error(429, "too_many_searches", "Too many."),
        "GET /v1/my/space-1/story?path=/citt%C3%A0" => r#"{"moments":[{"id":"3","taken_at":1700000000,"since":null},{"id":"4","taken_at":1700003600,"since":{"new":0,"changed":1,"moved":0,"gone":30}}],"today":{"new":0,"changed":0,"moved":0,"gone":0},"there_today":true}"#.to_owned(),
        "GET /v1/my/space-1/story?path=/odd" => r#"{"moments":[{"id":"3/../4","taken_at":1700000000,"since":null}],"today":null,"there_today":true}"#.to_owned(),
        "GET /v1/my/space-1/days/3/changes?path=/citt%C3%A0&limit=100" => r#"{"total":{"new":0,"changed":0,"moved":0,"gone":30},"differences":[{"change":"gone","kind":"file","inode":null,"then":{"path":"/citt%C3%A0/%FF.txt","size":"1500","changed_at":1690000000},"now":null,"files":null},{"change":"gone","kind":"file","inode":null,"then":{"path":"/../etc","size":"1","changed_at":1},"now":null,"files":null},{"change":"burnt","kind":"file","inode":null,"then":null,"now":null,"files":null}],"next":null,"partial":false}"#.to_owned(),
        "GET /v1/my/space-1/days/3/changes?path=/citt%C3%A0&limit=100&change=gone&after=100" => r#"{"total":{"new":0,"changed":0,"moved":0,"gone":30},"differences":[],"next":null,"partial":false}"#.to_owned(),
        "GET /v1/my/space-1/versions?path=/citt%C3%A0/%FF.txt" => r#"{"versions":[{"kind":"file","size":"2000","changed_at":1690000500,"newest":{"id":"4","taken_at":1700003600},"oldest":{"id":"4","taken_at":1700003600},"current":true},{"kind":"file","size":"1500","changed_at":1690000000,"newest":{"id":"3","taken_at":1700000000},"oldest":{"id":"3","taken_at":1700000000},"current":false}]}"#.to_owned(),
        "GET /v1/my/space-1/find?limit=10" => r#"{"found":[{"id":"bin:7:2:/a/x.txt","path":"/a/x.txt","kind":"file","size":"1500","files":null,"from":"bin","gone_at":1690000000,"there_today":true},{"id":"day:3:/b","path":"/b","kind":"folder","size":"0","files":null,"from":"day","gone_at":1700000000,"there_today":false}],"next":"10","partial":false,"nameless":2}"#.to_owned(),
        "GET /v1/my/space-1/find?limit=50&after=10" => r#"{"found":[],"next":null,"partial":false,"nameless":0}"#.to_owned(),
        "GET /v1/my/space-1/find?limit=50&name=citt%C3%A0%20%26" => r#"{"found":[{"id":"day:4:/citt%C3%A0%20%26.txt","path":"/citt%C3%A0%20%26.txt","kind":"file","size":"1500","files":null,"from":"day","gone_at":null,"there_today":true},{"id":"x","path":"/../etc","kind":"file","size":"1","files":null,"from":"day","gone_at":1,"there_today":false}],"next":null,"partial":false,"nameless":0}"#.to_owned(),
        "GET /v1/my/space-1/find?limit=50&name=often" => return error(429, "too_many_searches", "Too many."),
        "POST /v1/my/space-1/find/recover" => r#"{"id":"b1n","state":"done","result":{"path":"/a/x (2023).txt","files":0,"folders":0,"bytes":"0","left_out":0,"owner_only":0},"error":null}"#.to_owned(),
        "POST /v1/my/space-1/days/3/recover" => r#"{"id":"j0b","state":"running","result":null,"error":null}"#.to_owned(),
        "POST /v1/my/space-1/days/4/recover" => return error(429, "too_many_recoveries", "6 things an hour"),
        "GET /v1/my/space-1/jobs/j0b" => r#"{"id":"j0b","state":"done","result":{"path":"/citt%C3%A0/%FF%20(2023).txt","files":1,"folders":0,"bytes":"1500","left_out":0,"owner_only":0},"error":null}"#.to_owned(),
        "GET /v1/my/space-1/jobs/gone" => r#"{"id":"gone","state":"failed","result":null,"error":{"code":"refused","message":"The folder is gone.","next_step":"Bring back the folder.","request_id":"r"}}"#.to_owned(),
        "GET /v1/my/space-1/jobs/more" => r#"{"id":"more","state":"running","result":null,"error":null}"#.to_owned(),
        _ => return error(404, "not_there", "It is not there."),
    };
    (200, text)
}

fn past_server(h: &Home) -> Asked {
    answers(h, "versions.sock", past_answer)
}

fn answers(h: &Home, socket: &str, answer: fn(&str) -> (u16, String)) -> Asked {
    let asked = Asked::default();
    let all = Arc::clone(&asked);
    let listener = UnixListener::bind(h.dir.path().join(socket)).unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let all = Arc::clone(&all);
            let service = service_fn(move |r: Request<hyper::body::Incoming>| {
                let all = Arc::clone(&all);
                async move {
                    let address = format!("{} {}", r.method(), r.uri());
                    let body = r.into_body().collect().await.unwrap().to_bytes();
                    let line = format!("{address} {}", String::from_utf8_lossy(&body));
                    all.lock().unwrap().push(line.trim_end().to_owned());
                    let (status, text) = answer(&address);
                    let r = Response::builder().status(status);
                    Ok::<_, Infallible>(r.body(Full::new(Bytes::from(text))).unwrap())
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service),
            );
        }
    });
    asked
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_reads_the_story_of_a_folder() {
    let h = Home::with(true, true);
    let asked = past_server(&h);
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    let marco = h.invited("Marco", Role::Person, Some(1001)).await;
    let page = "/past/story?share=space-1&path=%2Fcitt%25C3%25A0";
    let whole = h.get(page, &anna).await;
    assert_eq!(whole.status, 200, "{}", whole.body);
    assert!(!whole.body.contains("<h2>Changes</h2>"));

    let day = h.get(&format!("{page}&day=3"), &anna).await.body;
    assert!(day.contains("<h2>Changes</h2>"), "{day}");
    // Only the row that makes sense, and that others were left out is said.
    assert_eq!(day.matches("action=\"/past/recover\"").count(), 1);
    assert!(day.contains("name=\"day\" value=\"3\""));
    assert!(day.contains("value=\"/citt%C3%A0/%FF.txt\"") && !day.contains("etc"));
    assert!(day.contains("may be higher"));
    let next = h
        .get(&format!("{page}&day=3&change=gone&after=100"), &anna)
        .await;
    assert!(next.body.contains("No files"), "{}", next.body);

    // A moment that is not kept any more, and another person.
    let lost = h.get(&format!("{page}&day=9"), &anna).await.body;
    assert!(lost.contains("no longer available") && lost.contains("class=\"month\""));
    // Without the differences, the calendar and the way to the old folder are still there.
    let untold = h.get(&format!("{page}&day=4"), &anna).await;
    assert_eq!(untold.status, 200);
    let (body, way) = (
        untold.body,
        "/past/folder?share=space%2D1&amp;day=4&amp;path=",
    );
    assert!(body.contains("Count not available") && body.contains("class=\"month\""));
    assert!(body.contains(way), "{body}");
    let before = asked.lock().unwrap().len();
    assert_eq!(h.get(page, &marco).await.status, 404);
    let ada = h.owner().await;
    assert_eq!(h.get(page, &ada).await.status, 404);
    let after = asked.lock().unwrap().split_off(before);
    assert!(!after.iter().any(|l| l.contains("/story")), "{after:?}");
    // A server that sends a number which is none is not believed.
    let odd = h.get("/past/story?share=space-1&path=%2Fodd", &anna).await;
    assert!(odd.status != 200 && !odd.body.contains("3/../4"));
}

fn story_answer(address: &str) -> (u16, String) {
    let text = match address {
        "GET /v1/audit" => r#"{"datasets":[{"name":"main disk","opened":false,"strict":false,"keep_days":90}]}"#,
        "GET /v1/datasets/main%20disk/story?path=/Foto&by=Ada" => r#"{"moments":[{"id":"3","taken_at":1700000000,"since":null}],"today":{"new":0,"changed":0,"moved":1,"gone":0},"there_today":true}"#,
        "GET /v1/datasets/main%20disk/snapshots/3/changes?path=/Foto&limit=100&by=Ada" => r#"{"total":{"new":0,"changed":0,"moved":1,"gone":0},"differences":[{"change":"moved","kind":"file","inode":"77","then":{"path":"/Foto/a","size":"1","changed_at":1},"now":{"path":"/Foto/%3Cb%3E%E2%80%AEx","size":"1","changed_at":1},"files":null}],"next":null,"partial":false}"#,
        _ => return (404, r#"{"error":{"code":"no_such_path","message":"nothing","next_step":"","request_id":"r"}}"#.to_owned()),
    };
    (200, text.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_reads_a_story_only_after_password_and_code() {
    let h = Home::with(true, true);
    let asked = answers(&h, "audit.sock", story_answer);
    let vera = h.invited("Vera", Role::Viewer, None).await;
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    let ada = h.owner().await;
    assert!(
        h.get("/shares", &ada)
            .await
            .body
            .contains("href=\"/story\"")
    );
    assert!(!h.get("/shares", &vera).await.body.contains("/story"));
    for other in [&vera, &anna] {
        assert_eq!(h.get("/story", other).await.status, 403);
        let got = h.post("/story/open", other, "password=x&code=0").await;
        assert_eq!(got.status, 403);
    }
    let to = "/story?at=%2FFoto&dataset=main%20disk&day=3";
    let got = h.get(to, &ada).await;
    assert!(got.body.contains("action=\"/story/open\""), "{}", got.body);
    assert!(got.body.contains("name=\"day\" value=\"3\""));
    let wrong = "password=wrong&code=000000";
    assert_eq!(h.post("/story/open", &ada, wrong).await.status, 403);
    assert!(asked.lock().unwrap().is_empty(), "nobody was let in yet");

    let form = format!("at=%2FFoto&dataset=main%20disk&day=3&{}", h.proof(0));
    let got = h.post("/story/open", &ada, &form).await;
    assert_eq!((got.status, got.location.as_str()), (303, to));
    let text = h.get(to, &ada).await.body;
    assert!(text.contains("&lt;b&gt;\u{fffd}x"), "{text}");
    assert!(!text.contains('\u{202e}') && !text.contains("<b>"));
    assert!(text.contains("href=\"/record?") && !text.contains("/past/recover"));
    let got = h.get("/story?path=nowhere", &ada).await;
    assert!(got.status == 404 && got.body.contains("Empty folder."));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_brings_an_old_version_back() {
    let h = Home::with(true, true);
    let asked = past_server(&h);
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    assert!(h.get("/", &anna).await.body.contains("href=\"/past\""));

    let days = h.get("/past", &anna).await;
    assert_eq!(days.status, 200);
    // The server did not count today: the days are there all the same, and say so.
    for day in [3, 4] {
        let link = format!("/past/story?share=space%2D1&amp;path=%2F&amp;day={day}");
        assert!(days.body.contains(&link), "{}", days.body);
    }
    assert!(!days.body.contains("space-2"), "{}", days.body);

    let top = h
        .get("/past/folder?share=space-1&day=4&path=%2F", &anna)
        .await;
    assert_eq!(top.status, 200);
    let (folder, file) = (
        top.body.find("città").unwrap(),
        top.body.find("&lt;script&gt;\u{fffd}.txt").unwrap(),
    );
    assert!(folder < file, "folders come first");
    assert!(top.body.contains("path=%2Fcitt%25C3%25A0"), "{}", top.body);
    // The names that are none are left out.
    assert!(!top.body.contains("a/b") && !top.body.contains(">..<"));

    let way = "share=space-1&day=4&path=%2Fcitt%25C3%25A0%2F%25FF.txt";
    let file = h.get(&format!("/past/file?{way}"), &anna).await;
    assert_eq!(file.status, 200);
    // Only the version that is not the one of today can be brought back, from its own day.
    assert_eq!(file.body.matches("action=\"/past/recover\"").count(), 1);
    assert!(file.body.contains("name=\"day\" value=\"3\""));
    assert!(file.body.contains("value=\"/citt%C3%A0/%FF.txt\""));

    // A link brings nothing back.
    let old = way.replace("day=4", "day=3");
    assert_eq!(
        h.get(&format!("/past/recover?{old}"), &anna).await.status,
        404
    );
    assert!(!asked.lock().unwrap().iter().any(|a| a.starts_with("POST")));
    let went = h.post("/past/recover", &anna, &old).await;
    assert_eq!(
        (went.status, went.location.as_str()),
        (303, "/past/job?share=space%2D1&job=j0b")
    );
    let posts: Vec<String> = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a.starts_with("POST"))
        .cloned()
        .collect();
    assert_eq!(
        posts,
        [r#"POST /v1/my/space-1/days/3/recover {"path":"/citt%C3%A0/%FF.txt"}"#]
    );
    // The log says who, not which file: owners read it.
    let brought = || {
        let log = std::fs::read_to_string(h.dir.path().join("log.jsonl")).unwrap();
        assert!(!log.contains("txt"), "{log}");
        log.matches("brought_back").count()
    };
    assert_eq!(brought(), 1);

    let done = h.get(&went.location, &anna).await;
    assert!(
        done.body.contains("\u{fffd} (2023).txt") && done.body.contains("città"),
        "{}",
        done.body
    );
    assert!(!done.body.contains("http-equiv"));
    let more = h.get("/past/job?share=space-1&job=more", &anna).await;
    assert!(
        more.body
            .contains("content=\"1;url=/past/job?share=space%2D1&amp;job=more&amp;again=1\""),
        "{}",
        more.body
    );

    let later = h
        .get("/past/job?share=space-1&job=more&again=1", &anna)
        .await;
    assert!(later.body.contains("content=\"3;url="), "{}", later.body);
    let gone = h.get("/past/job?share=space-1&job=gone", &anna).await;
    assert!(gone.body.contains("Restore the whole folder"));

    let full = h.post("/past/recover", &anna, way).await;
    assert_eq!(full.status, 409);
    assert!(
        full.body.contains("Try again in 12 minutes.") && !full.body.contains("6 things"),
        "{}",
        full.body
    );
    assert_eq!(brought(), 1, "what the server refused is no entry");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_finds_a_deleted_file_and_brings_it_back() {
    let h = Home::with(true, true);
    let asked = past_server(&h);
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;

    let first = h.get("/past", &anna).await.body;
    assert!(first.contains("value=\"bin:7:2:/a/x.txt\""), "{first}");
    assert!(first.contains("deleted 22 Jul 2023"), "{first}");
    // A day shows only that it was still there, not when it went.
    assert!(
        first.contains("folder, last present 14 Nov 2023"),
        "{first}"
    );
    assert!(first.contains("2 recently deleted files"), "{first}");
    let more = "/past/find?share=space%2D1&amp;name=&amp;after=10";
    assert!(first.contains(more), "{first}");
    let rest = h.get(&more.replace("&amp;", "&"), &anna).await;
    assert!(rest.status == 200 && rest.body.contains("No files"));

    // What is still there leads to its versions, and a path that leads out is left out and counted as such.
    let found = h
        .get("/past/find?share=space-1&name=a%2Fcitt%C3%A0+%26", &anna)
        .await;
    assert_eq!(found.status, 200, "{}", found.body);
    assert!(
        found.body.contains(
            "/past/file?share=space%2D1&amp;day=4&amp;path=%2Fcitt%25C3%25A0%2520%2526%2Etxt"
        ),
        "{}",
        found.body
    );
    assert!(!found.body.contains("action=\"/past/find/recover\"") && !found.body.contains("etc"));
    assert!(found.body.contains("Search incomplete"));
    let often = h.get("/past/find?share=space-1&name=often", &anna).await;
    assert!(often.status == 409 && often.body.contains("many searches in a row"));

    let before = asked.lock().unwrap().len();
    for short in ["x", "..", "a%2F+b"] {
        let got = h
            .get(&format!("/past/find?share=space-1&name={short}"), &anna)
            .await;
        assert!(got.body.contains("at least two letters"), "{short}");
    }
    assert!(
        !asked
            .lock()
            .unwrap()
            .iter()
            .skip(before)
            .any(|a| a.contains("/find"))
    );

    // A link brings nothing back.
    let form = "share=space-1&id=bin%3A7%3A2%3A%2Fa%2Fx.txt";
    let link = format!("/past/find/recover?{form}");
    assert_eq!(h.get(&link, &anna).await.status, 404);
    let went = h.post("/past/find/recover", &anna, form).await;
    assert_eq!(
        (went.status, went.location.as_str()),
        (303, "/past/job?share=space%2D1&job=b1n")
    );
    let posts: Vec<String> = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a.starts_with("POST"))
        .cloned()
        .collect();
    assert_eq!(
        posts,
        [r#"POST /v1/my/space-1/find/recover {"id":"bin:7:2:/a/x.txt"}"#]
    );
    let log = std::fs::read_to_string(h.dir.path().join("log.jsonl")).unwrap();
    assert!(log.matches("brought_back").count() == 1 && !log.contains("x.txt"));
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_reaches_the_old_versions_of_somebody_else() {
    let h = Home::with(true, true);
    let asked = past_server(&h);
    let ada = h.invited("Ada", Role::Owner, Some(1000)).await;
    let vera = h.invited("Vera", Role::Viewer, Some(1000)).await;
    let marco = h.invited("Marco", Role::Person, Some(1001)).await;
    // Neither an owner nor a viewer, even with the number of the person.
    for token in [&ada, &vera] {
        assert_eq!(h.get("/past", token).await.status, 404);
        let r = h
            .get("/past/folder?share=space-1&day=4&path=%2F", token)
            .await;
        assert_eq!(r.status, 404);
        let r = h.get("/past/find?share=space-1&name=x.txt", token).await;
        assert_eq!(r.status, 404);
        let form = "share=space-1&id=bin%3A7%3A2%3A%2Fa%2Fx.txt";
        let r = h.post("/past/find/recover", token, form).await;
        assert_eq!(r.status, 404);
        assert_eq!(
            h.post("/past/recover", token, "share=space-1&day=3&path=a")
                .await
                .status,
            404
        );
    }
    assert_eq!(h.get("/past", "").await.location, "/sign-in?to=%2Fpast");
    assert!(asked.lock().unwrap().is_empty(), "the server was asked");

    let days = h.get("/past", &marco).await;
    assert_eq!(days.status, 200);
    assert!(days.body.contains("space-2") && !days.body.contains("space-1"));
    assert!(
        days.body
            .contains("Previous versions of these files are not kept"),
        "{}",
        days.body
    );
    for path in [
        "/past/folder?share=space-1&day=4&path=%2F",
        "/past/file?share=space-1&day=4&path=a",
        "/past/job?share=space-1&job=j0b",
        "/past/folder?share=space-2/../space-1&day=4&path=%2F",
        "/past/folder?share=space-2&day=4/../3&path=%2F",
        "/past/folder?share=space-2&day=4&path=..%2Fx",
        "/past/folder?share=space-2&day=4&path=%2F&after=1%26path%3D%2F",
        "/past/job?share=space-2&job=..%2F..%2Fspace-1%2Fjobs%2Fj0b",
        "/past/find?share=space-1&name=x.txt",
        "/past/find?share=space-2&name=xx&after=1%26name%3Da",
        "/past/folder?share=space-2",
        "/past/folder?x",
    ] {
        assert_eq!(h.get(path, &marco).await.status, 404, "{path}");
    }
    assert_eq!(
        h.post("/past/recover", &marco, "share=space-1&day=3&path=a")
            .await
            .status,
        404
    );
    assert_eq!(
        h.post("/past/find/recover", &marco, "share=space-1&id=a")
            .await
            .status,
        404
    );
    assert_eq!(
        h.post("/past/recover", &marco, "share=space-2&day=3&path=%2F")
            .await
            .status,
        404
    );
    let asked = asked.lock().unwrap();
    assert!(
        !asked
            .iter()
            .any(|a| a.contains("space-1") || a.starts_with("POST")),
        "{asked:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn old_versions_are_off_until_somebody_turns_them_on() {
    let h = Home::new(true);
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    assert!(!h.get("/", &anna).await.body.contains("/past"));
    assert_eq!(h.get("/past", &anna).await.status, 404);
    // On, but the server is not there.
    let h = Home::with(true, true);
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    assert_eq!(h.get("/past", &anna).await.status, 502);
}

#[tokio::test(flavor = "multi_thread")]
async fn old_versions_are_not_shown_to_the_internet() {
    let h = Home::with(true, true);
    let asked = past_server(&h);
    h.invited("Anna", Role::Person, Some(1000)).await;
    let ask = async |method: &str, path: &str, token: &str, form: String| {
        let r = Request::builder()
            .method(method)
            .uri(path)
            .header("host", NAME)
            .header("cf-connecting-ip", "203.0.113.7")
            .header("cf-access-jwt-assertion", "x")
            .header("cookie", format!("__Host-nerofs={token}"))
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/x-www-form-urlencoded");
        h.arrive(Arrival::Public, r.body(Full::from(form)).unwrap())
            .await
    };
    let form = format!("name=Anna&{}", h.proof(0));
    let anna = token(&ask("POST", "/sign-in", "", form).await);
    let own = ask("GET", "/", &anna, String::new()).await;
    assert!(own.status == 200 && !own.body.contains("/past"));
    let way = "share=space-1&day=3&path=a".to_owned();
    for (method, path) in [
        ("GET", "/past"),
        ("GET", "/past/folder?share=space-1&day=4&path=%2F"),
        ("GET", "/past/job?share=space-1&job=j0b"),
        ("POST", "/past/recover"),
        ("GET", "/past/find?share=space-1&name=x.txt"),
        ("POST", "/past/find/recover"),
    ] {
        let got = ask(method, path, &anna, way.clone()).await;
        assert_eq!(got.status, 403, "{method} {path}");
    }
    assert!(asked.lock().unwrap().is_empty());
}

/// A record in which Anna (1000) deleted something, and with names that would like to be more than names.
fn audit_answer(address: &str) -> (u16, String) {
    let first = "GET /v1/datasets/main%20disk/audit?limit=100&what=deleted&by=Ada&since=";
    let text = if address == "GET /v1/audit" {
        r#"{"datasets":[{"name":"main disk","opened":false,"strict":false,"keep_days":90},{"name":"family","opened":false,"strict":false,"keep_days":90}]}"#
    } else if address.starts_with("GET /v1/datasets/family/audit?") {
        r#"{"events":[],"next":null}"#
    } else if address.starts_with(first) && address.ends_with("&uid=1001") {
        return (
            429,
            r#"{"error":{"code":"too_many","message":"240 pages.","next_step":"Try again in 12 minutes.","request_id":"r"}}"#.to_owned(),
        );
    } else if address.starts_with(first) && address.ends_with("&path=/citt%C3%A0/%26by%3DEve") {
        // Nothing yet, and still not the end.
        r#"{"events":[],"next":"40"}"#
    } else if address.starts_with(first) && address.ends_with("&before=40") {
        r#"{"events":[],"next":null}"#
    } else if address.starts_with(first) && address.ends_with("&path=/lungo") {
        r#"{"events":[],"next":"30"}"#
    } else if address.starts_with(first) && address.ends_with("&path=/lungo&before=30") {
        return (
            429,
            r#"{"error":{"code":"too_many","message":"240 pages.","next_step":"Try again in 12 minutes.","request_id":"r"}}"#.to_owned(),
        );
    } else if address.starts_with(first) && address.ends_with("&path=/busta") {
        // Nothing with that name, but the server says where it can be hidden.
        r#"{"events":[
{"number":"14","kind":"started","at":1700000500,"since":1700000400},
{"number":"13","kind":"deleted","at":1700000300,"since":1700000000,"count":15000,"uid":1000,"address":"192.168.1.20","what":"deleted","path":{"known":"/Foto/1.jpg"},"to_path":{"known":"/Foto/9.jpg"}},
{"number":"12","kind":"lost","at":1700000000,"since":1699999000,"count":12,"what":"deleted"},
{"number":"11","kind":"painted"},
{"number":"10","kind":"lost","at":1699998000,"since":1699997000},
{"number":"9","kind":"lost","at":1699996000}],"next":null}"#
    } else if address.starts_with(first) {
        r#"{"events":[
{"number":"9","kind":"renamed","at":1700000300,"uid":1000,"address":"192.168.1.20","path":{"known":"/Foto/%3Cb%3E%E2%80%AEgpj.exe"},"to_path":{"known":"/.bin/1"},"into_bin":true},
{"number":"8","kind":"renamed","at":1700000200,"uid":1001,"claimed_uid":0,"path":{"known":"/Foto/.tmp1"},"to_path":{"known":"/Foto/conti.ods"},"replaced":true},
{"number":"7","kind":"deleted","at":1700000100,"uid":4242,"path":"erased"}],"next":"7"}"#
    } else if address.contains("&what=record&") {
        r#"{"events":[
{"number":"6","kind":"quiet","at":1700000100},
{"number":"5","kind":"record_read","at":1700000050,"caller":"Ada","text":"changes what=deleted"},
{"number":"4","kind":"lost","at":1700000000,"count":12,"what":"deleted"},
{"number":"3","kind":"painted"}],"next":null}"#
    } else {
        return (400, "{}".to_owned());
    };
    (200, text.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_sees_who_did_what_only_after_password_and_code() {
    let h = Home::with(true, true);
    let asked = answers(&h, "audit.sock", audit_answer);
    let vera = h.invited("Vera", Role::Viewer, None).await;
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    let ada = h.owner().await;
    let shares = h.get("/shares", &ada).await.body;
    assert!(shares.contains("href=\"/record\""), "{shares}");
    assert!(!h.get("/shares", &vera).await.body.contains("/record"));
    for other in [&vera, &anna] {
        assert_eq!(h.get("/record", other).await.status, 403);
        let got = h.post("/record/open", other, "password=x&code=0").await;
        assert_eq!(got.status, 403);
    }
    // Closed, whatever is asked, and it keeps what they came for.
    let to = "/record?what=deleted&days=7&uid=1000";
    let got = h.get(to, &ada).await;
    assert!(got.body.contains("action=\"/record/open\""), "{}", got.body);
    assert!(got.body.contains("name=\"uid\" value=\"1000\""));
    let got = h
        .post("/record/open", &ada, "password=wrong&code=000000")
        .await;
    assert_eq!(got.status, 403, "{}", got.body);
    assert!(h.get("/record", &ada).await.body.contains("/record/open"));
    assert!(asked.lock().unwrap().is_empty(), "nobody was let in yet");

    let form = format!("what=deleted&days=7&{}", h.proof(0));
    let got = h.post("/record/open", &ada, &form).await;
    assert_eq!(got.status, 303, "{}", got.body);
    assert_eq!(got.location, "/record?what=deleted&days=7");
    let page = h.get(&got.location, &ada).await;
    assert_eq!(page.status, 200, "{}", page.body);
    let text = page.body;
    // Neither a name nor a sign that turns the words around does anything.
    assert!(
        text.contains("<bdi>&lt;b&gt;\u{fffd}gpj.exe</bdi>"),
        "{text}"
    );
    assert!(!text.contains('\u{202e}') && !text.contains("<b>"));
    assert!(
        text.contains(">Anna (1000)</a></bdi> deleted <bdi>"),
        "{text}"
    );
    assert!(text.contains("from <bdi>192.168.1.20</bdi>"));
    // What is gone comes first, not the file that took its place.
    assert!(
        text.contains(
            ">Marco (1001)</a></bdi> replaced <bdi>conti.ods</bdi> with <bdi>.tmp1</bdi>"
        )
    );
    assert!(text.contains("identity reported by the device: <bdi>user 0</bdi>"));
    assert!(text.contains("user 4242") && text.contains("name no longer stored"));
    assert!(text.contains("before=7"), "older ones");

    // A name that looks like another question stays a name, and the page goes on by itself where nothing was found.
    let got = h
        .get("/record?name=citt%C3%A0%2F..%2F%26by%3DEve&days=0", &ada)
        .await;
    assert_eq!(
        got.status, 502,
        "without a day the fake server knows nothing"
    );
    let got = h
        .get("/record?name=citt%C3%A0%2F..%2F%26by%3DEve", &ada)
        .await;
    assert!(got.body.contains("No results"), "{}", got.body);
    let got = h.get("/record?uid=1001", &ada).await;
    assert_eq!(got.status, 409);
    assert!(got.body.contains("Try again in 12 minutes."));
    let text = h.get("/record?what=record", &ada).await.body;
    assert!(
        text.contains("from this console, for <bdi>Ada</bdi>"),
        "{text}"
    );
    assert!(text.contains("Missing events: 12 deletions") && text.contains("Unreadable event"));

    // A search that is stopped on its way goes on from there, and only then says why it cannot.
    let text = h.get("/record?name=lungo", &ada).await.body;
    assert!(
        text.contains("No results so far") && text.contains("before=30"),
        "{text}"
    );
    let got = h.get("/record?name=lungo&before=30", &ada).await;
    assert_eq!(got.status, 409);
    assert!(got.body.contains("Try again in 12 minutes.") && got.body.contains("before=30"));

    // The server passes over a damaged part without a line, so the page says it, and only where it is so.
    let damaged = "Audit log partly damaged";
    let text = h.get("/record?dataset=family", &ada).await.body;
    assert!(text.contains(damaged) && text.contains("No results"));
    assert!(!h.get("/record", &ada).await.body.contains(damaged));

    // What may hide an answer is no answer.
    let text = h.get("/record?name=busta", &ada).await.body;
    assert!(text.contains("No results") && !text.contains("Audit log partly damaged"));
    assert!(
        text.contains("deleted 15,000 files") && text.contains("only the number is shown"),
        "{text}"
    );
    assert!(text.contains("Unreadable section: some events may be missing"));
    assert!(text.contains("Unreadable section: earlier events may be missing"));
    assert!(!text.contains("Missing events: 0"), "nobody knows how many");
    assert!(text.contains("First: <bdi>1.jpg</bdi>. Last: <bdi>9.jpg</bdi>"));
    assert!(text.contains("after an unexpected stop") && text.contains("Unreadable event"));
    for line in asked.lock().unwrap().iter() {
        assert!(!line.contains("by=Eve"), "{line}");
    }

    // Another browser of hers is closed still, and nothing of it is there from outside.
    let form = format!("name=Ada&{}", h.proof(1));
    let other = token(&h.post("/sign-in", "", &form).await);
    assert!(h.get("/record", &other).await.body.contains("/record/open"));
    let log = h.get("/people", &ada).await.body;
    assert!(log.contains("opened the audit log"), "{log}");
}

#[tokio::test]
async fn without_a_record_the_page_says_how_to_begin() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let got = h.get("/record", &ada).await;
    assert!(got.body.contains("[audit]") && got.body.contains("Before turning it on, tell users"));
}

/// A folder of Anna's (1000), with names that would like to be more than names.
fn permissions_answer(address: &str) -> (u16, String) {
    if address == "GET /v1/audit" {
        return audit_answer(address);
    }
    let first = "GET /v1/datasets/family/permissions?path=/Foto/%3Cb%3E%E2%80%AEx&uids=";
    if address.starts_with(first) && address.ends_with("&by=Ada") {
        let text = r#"{"thing":"folder","steps":[
{"name":"","uid":0,"gid":0,"mode":493},{"name":"Foto","uid":1000,"gid":50,"mode":488},{"name":"%3Cb%3E%E2%80%AEx","uid":4242,"gid":60,"mode":448}],
"shares":[{"name":"casa","from":0,"zones":["lan"],"root":true,"users":[
{"uid":1000,"known":"claimed","reach":"yes","read":"yes","change":"no","enter":"yes","stopped_at":null,"groups":[],"remove":"in_group"},
{"uid":1001,"known":"claimed","reach":"in_group","read":"yes","change":"yes","enter":"yes","stopped_at":null,"groups":[50],"remove":"no"},
{"uid":1002,"known":"vouched","reach":"yes","read":"yes","change":"yes","enter":"yes","stopped_at":null,"groups":[],"remove":"no"},
{"uid":4294967295,"known":"others","reach":"no","read":"yes","change":"yes","enter":"yes","stopped_at":1,"groups":[],"remove":"no"},
{"uid":1003,"known":"claimed","reach":"in_group","read":"no","change":"no","enter":"no","stopped_at":null,"groups":[50],"remove":"no"}],"more_users":7},
{"name":"old","from":0,"zones":[],"root":false,"users":[],"more_users":0},
{"name":"mesh","from":0,"zones":["neronet"],"root":false,"users":[],"more_users":0}],
"folders":["%22onclick%3D%22x"],"more_folders":false}"#;
        return (200, text.to_owned());
    }
    if address.contains("/permissions?path=/nowhere&") {
        return (404, r#"{"error":{"code":"no_such_path","message":"there is nothing at that path","next_step":"","request_id":"r"}}"#.to_owned());
    }
    (400, "{}".to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_sees_who_may_open_a_folder_only_after_password_and_code() {
    let h = Home::with(true, true);
    let asked = answers(&h, "audit.sock", permissions_answer);
    let vera = h.invited("Vera", Role::Viewer, None).await;
    let anna = h.invited("Anna", Role::Person, Some(1000)).await;
    let ada = h.owner().await;
    assert!(
        h.get("/shares", &ada)
            .await
            .body
            .contains("href=\"/permissions\"")
    );
    assert!(!h.get("/shares", &vera).await.body.contains("/permissions"));
    for other in [&vera, &anna] {
        assert_eq!(h.get("/permissions", other).await.status, 403);
        let got = h
            .post("/permissions/open", other, "password=x&code=0")
            .await;
        assert_eq!(got.status, 403);
    }
    let to = "/permissions?at=%2FFoto%2F%253Cb%253E%25E2%2580%25AEx&dataset=family";
    let got = h.get(to, &ada).await;
    assert!(
        got.body.contains("action=\"/permissions/open\""),
        "{}",
        got.body
    );
    let got = h
        .post("/permissions/open", &ada, "password=wrong&code=000000")
        .await;
    assert_eq!(got.status, 403, "{}", got.body);
    assert!(asked.lock().unwrap().is_empty(), "nobody was let in yet");
    let form = format!(
        "at=%2FFoto%2F%253Cb%253E%25E2%2580%25AEx&dataset=family&{}",
        h.proof(0)
    );
    let got = h.post("/permissions/open", &ada, &form).await;
    assert_eq!(
        (got.status, got.location.as_str()),
        (303, to),
        "{}",
        got.body
    );

    let got = h.get(to, &ada).await;
    assert_eq!(got.status, 200, "{}", got.body);
    let text = got.body;
    assert!(text.contains("<bdi>&lt;b&gt;\u{fffd}x</bdi>"), "{text}");
    assert!(!text.contains('\u{202e}') && !text.contains("<b>") && !text.contains("\"onclick"));
    let row = |who: &str| {
        let from = text.find(&format!("<bdi>{who}"));
        let from = from
            .or_else(|| text.find(&format!("<strong>{who}")))
            .unwrap();
        let rest = text.get(from..).unwrap();
        rest.split("</li>").next().unwrap().to_owned()
    };
    assert!(row("Anna</bdi></strong>").contains("Read-only"));
    assert!(
        row("Marco</bdi></strong>").contains("Depends on group 50"),
        "{text}"
    );
    assert!(
        row("Marco</bdi></strong>").contains("In the group: read and write. Outside: no access.")
    );
    assert!(
        row("Anna</bdi></strong>")
            .contains("Can still rename the folder, or delete it if it is empty, in group 50")
    );
    // The numbers wait behind a line that opens.
    assert!(
        text.contains("<summary>Details</summary>")
            && text.contains("<dt>UID of <bdi>Anna</bdi></dt><dd>1000</dd>"),
        "{text}"
    );
    assert!(text.contains("Nobody") && text.contains("NeroNet users not shown: 7"));
    // Something newer than this console is not shown as good or bad.
    assert!(row("user 1002").contains("Unknown") && !row("user 1002").contains("change"));
    // A folder that a group may open is not what stops somebody whom the last one stops anyhow.
    let last = row("user 1003");
    assert!(last.contains("No access") && !last.contains("Blocked by"));
    let others = row("Everyone else");
    assert!(
        others.contains("No access")
            && others.contains("Blocked by the folder “<bdi>Foto</bdi>” of")
    );
    assert!(text.contains("Local administrator of any device") && text.contains("Not reachable"));

    let got = h
        .get("/permissions?path=nowhere%2F..&dataset=family", &ada)
        .await;
    assert_eq!(got.status, 404);
    assert!(got.body.contains("Path not found"), "{}", got.body);
    // What somebody types leads to no other question.
    let before = asked.lock().unwrap().len();
    h.get("/permissions?path=%2Fa%26by%3DEve%3F&dataset=..%2Fx", &ada)
        .await;
    let line = asked.lock().unwrap().get(before + 1).unwrap().clone();
    assert!(
        line.starts_with("GET /v1/datasets/main%20disk/permissions?path=/a%26by%3DEve%3F&uids="),
        "{line}"
    );
    // The same door as the log, and closed in another browser.
    assert!(!h.get("/record", &ada).await.body.contains("/record/open"));
    let form = format!("name=Ada&{}", h.proof(1));
    let other = token(&h.post("/sign-in", "", &form).await);
    let got = h.get("/permissions", &other).await;
    assert!(got.body.contains("/permissions/open"));
}

#[tokio::test]
async fn without_its_door_the_page_of_permissions_says_how_to_open_it() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let got = h.get("/permissions", &ada).await;
    assert!(got.body.contains("[audit]") && got.body.contains("Before turning it on, tell users"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_puts_an_alert_aside_and_takes_it_back_at_home_only() {
    let h = Home::with(true, true);
    let ada = h.owner().await;
    let vera = h.invited("Vera", Role::Viewer, None).await;
    let page = h.get("/", &ada).await.body;
    let form = "dataset=family&code=backup-unknown";
    let button = "action=\"/alert/aside\"";
    assert!(page.contains(button), "{page}");
    assert!(!h.get("/", &vera).await.body.contains(button));
    assert_eq!(h.post("/alert/aside", &vera, form).await.status, 403);
    // One that cannot wait, one that is not there.
    for other in [
        "dataset=family&code=audit-damaged",
        "dataset=family&code=disk-low",
        "dataset=x&code=backup-unknown",
    ] {
        h.post("/alert/aside", &ada, other).await;
        assert_eq!(h.get("/", &ada).await.body, page, "{other}");
    }
    let done = h.post("/alert/aside", &ada, form).await;
    assert_eq!((done.status, done.location.as_str()), (303, "/"));
    let waits = h.get("/", &vera).await.body;
    assert!(
        waits.contains("Snoozed") && waits.contains(", by Ada"),
        "{waits}"
    );
    assert!(!waits.contains("/alert/back"));
    let log = h.get("/people", &ada).await.body;
    assert!(
        log.contains("snoozed an alert: backup-unknown, family"),
        "{log}"
    );
    assert_eq!(h.post("/alert/back", &vera, form).await.status, 403);
    assert_eq!(h.post("/alert/back", &ada, form).await.status, 303);
    assert_eq!(h.get("/", &ada).await.body, page);
}

/// What follows the name of an attribute on a page, up to the quote.
fn after<'a>(page: &'a str, what: &str) -> &'a str {
    assert!(page.contains(what), "{what} is not in {page}");
    let rest = page.split(what).nth(1).unwrap();
    rest.split('"').next().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn after_signing_in_the_page_that_was_asked_for_opens() {
    let h = Home::new(true);
    let ada = h.owner().await;
    // An address of ours, and how it stands on the way.
    for (asked, on_the_way, then) in [
        ("/space", "/sign-in?to=%2Fspace", "/space"),
        // The script loads an open page again; that is the page itself.
        ("/copies?look", "/sign-in?to=%2Fcopies", "/copies"),
        (
            "/person?name=Vera+%26+%C3%A8&evil=1",
            "/sign-in?to=%2Fperson%3Fname%3DVera%2520%2526%2520%25C3%25A8",
            "/person?name=Vera%20%26%20%C3%A8",
        ),
        ("/", "/sign-in", "/"),
        ("/nothing", "/sign-in", "/"),
        ("/oidc/start", "/sign-in", "/"),
        ("/sign-in?to=%2F%2Fevil.example", "", "/"),
    ] {
        let mut door = on_the_way.to_owned();
        if door.is_empty() {
            asked.clone_into(&mut door);
        } else {
            let got = h.get(asked, "").await;
            assert_eq!((got.status, got.location.as_str()), (303, on_the_way));
        }
        let page = h.get(&door, "").await;
        assert_eq!(page.status, 200, "{}", page.body);
        // A page that somebody asked for is not lost by a mistake.
        let to = after(&page.body, "name=\"to\" value=\"").replace("&amp;", "&");
        assert_eq!(to, then);
    }
    let to = "%2Fperson%3Fname%3DAda";
    let wrong = format!("name=Ada&password=wrong&code=000000&to={to}");
    let got = h.post("/sign-in", "", &wrong).await;
    assert_eq!(got.status, 403);
    assert_eq!(after(&got.body, "name=\"to\" value=\""), "/person?name=Ada");
    let form = format!("name=Ada&{}&to={to}", h.proof(0));
    let got = h.post("/sign-in", "", &form).await;
    assert_eq!(
        (got.status, got.location.as_str()),
        (303, "/person?name=Ada")
    );
    assert_eq!(h.get(&got.location, &token(&got)).await.status, 200);
    // Whoever may not see it is not shown it: this decides nothing about rights.
    let vera = h.invited("Vera", Role::Viewer, None).await;
    assert_eq!(h.get(&got.location, &vera).await.status, 403);
    let kept = std::fs::read_to_string(h.dir.path().join("log.jsonl")).unwrap();
    assert!(!kept.contains("/person") && !kept.contains("%2F"));
    assert_eq!(h.get("/", &ada).await.status, 200);
}

/// Somebody sends a link to our own sign-in page that should lead elsewhere afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_never_leads_away_from_the_console() {
    let h = Home::new(true);
    let long = format!("/person?name={}", "a".repeat(2000));
    h.owner().await;
    let mut n = 0;
    for bad in [
        "//evil.example",
        "///evil.example",
        "/\\evil.example",
        "\\\\evil.example",
        "https://evil.example/",
        "https:evil.example",
        "javascript:alert(1)",
        "evil.example",
        "",
        "/space/../../evil",
        "/space#x",
        "/space\r\nSet-Cookie: a=b",
        "/person?name=a\r\nSet-Cookie: a=b",
        "/person?name=%0d%0aSet-Cookie:a",
        "/person?name=%00",
        "/person?name=a&name=b",
        "/person?name=%ff",
        "/person?name",
        "/\t/evil.example",
        " //evil.example",
        "/%2Fevil.example",
        "/@evil.example",
        "/sign-out",
        "/me/sessions",
        "/pulse",
        "/oidc/callback?state=a&code=b",
        "/assets/console.js",
        &long,
    ] {
        let sent: String = bad.bytes().map(|b| format!("%{b:02X}")).collect();
        let page = h.get(&format!("/sign-in?to={sent}"), "").await;
        assert_eq!(page.status, 200, "{bad:?}");
        assert_eq!(after(&page.body, "name=\"to\" value=\""), "/", "{bad:?}");
        assert!(!page.body.contains("evil"), "{bad:?}");
        let page = h.get(&format!("/welcome?to={sent}"), "").await;
        assert_eq!(after(&page.body, "name=\"to\" value=\""), "/", "{bad:?}");
        // The form says so too, and it is a form that somebody else could have filled in.
        let form = format!("language=en&to={sent}");
        let got = h.post("/sign-in/language", "", &form).await;
        assert_eq!(got.location, "/sign-in", "{bad:?}");
        assert_eq!(got.headers.get_all("set-cookie").iter().count(), 1);
        if n < 2 {
            let got = h
                .post(
                    "/sign-in",
                    "",
                    &format!("name=Ada&{}&to={sent}", h.proof(n)),
                )
                .await;
            assert_eq!((got.status, got.location.as_str()), (303, "/"), "{bad:?}");
            n += 1;
        }
    }
    // What stays of a query is written again, so nothing in it can be more than a value.
    let sent = "%2Fperson%3Fname%3D%2F%2Fevil.example%2F%5C%23%3Cb%3E%22";
    let page = h.get(&format!("/sign-in?to={sent}"), "").await;
    assert_eq!(
        after(&page.body, "name=\"to\" value=\""),
        "/person?name=%2F%2Fevil%2Eexample%2F%5C%23%3Cb%3E%22"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_leads_to_the_page_that_was_asked_for_too() {
    let h = Home::new(true);
    let page = h.get("/sign-in?to=%2Fcopies", "").await.body;
    assert!(page.contains("href=\"/welcome?to=%2Fcopies\""), "{page}");
    let page = h.get("/welcome?to=%2Fcopies", "").await.body;
    assert_eq!(after(&page, "name=\"to\" value=\""), "/copies");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (code, i) = invitation("Vera", Role::Viewer, None, i64::try_from(now).unwrap()).unwrap();
    leave_invitation(h.dir.path(), &i).unwrap();
    let got = h.post("/welcome", "", "invitation=x&to=%2Fcopies").await;
    assert_eq!(after(&got.body, "name=\"to\" value=\""), "/copies");
    let form = format!("invitation={code}&to=%2Fcopies");
    let page = h.post("/welcome", "", &form).await.body;
    assert_eq!(after(&page, "name=\"to\" value=\""), "/copies");
    let key = page
        .split("Enter this key in the app:")
        .nth(1)
        .and_then(|p| p.split("<code>").nth(1)?.split('<').next());
    let wrong = format!("invitation={code}&password={PASSWORD}&code=000000&to=%2Fcopies");
    let got = h.post("/join", "", &wrong).await;
    assert_eq!(after(&got.body, "name=\"to\" value=\""), "/copies");
    let six = app(key.unwrap(), 0);
    let form = format!("invitation={code}&password={PASSWORD}&code={six}&to=%2Fcopies");
    let got = h.post("/join", "", &form).await;
    assert_eq!((got.status, got.location.as_str()), (303, "/copies"));
}

/// The names of files in an address reach neither the log nor the door behind which they stand.
#[tokio::test(flavor = "multi_thread")]
async fn the_log_keeps_its_own_door_after_the_sign_in() {
    let h = Home::with(true, true);
    let asked = answers(&h, "audit.sock", audit_answer);
    h.owner().await;
    let got = h
        .get("/record?name=Foto%2Fcitt%C3%A0&days=30&what=x", "")
        .await;
    let page = h.get(&got.location, "").await.body;
    let to = after(&page, "name=\"to\" value=\"").replace("&amp;", "&");
    assert_eq!(to, "/record?what=deleted&days=30&name=Foto%2Fcitt%C3%A0");
    let sent: String = to.bytes().map(|b| format!("%{b:02X}")).collect();
    let form = format!("name=Ada&{}&to={sent}", h.proof(0));
    let got = h.post("/sign-in", "", &form).await;
    assert_eq!(got.location, to);
    let page = h.get(&to, &token(&got)).await.body;
    assert!(page.contains("action=\"/record/open\""), "{page}");
    assert!(asked.lock().unwrap().is_empty(), "nobody was let in yet");
    let kept = std::fs::read_to_string(h.dir.path().join("log.jsonl")).unwrap();
    assert!(!kept.contains("Foto"));
    let got = h.get("/permissions?path=/Foto//../a%20b", "").await;
    let page = h.get(&got.location, "").await.body;
    assert_eq!(
        after(&page, "name=\"to\" value=\""),
        "/permissions?at=%2FFoto%2Fa%2520b"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_language_of_the_browser_counts_until_one_is_chosen() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let ask = async |path: &str, browser: &str, cookies: String| {
        let r = Request::get(path)
            .header("host", HOST)
            .header("accept-language", browser)
            .header("cookie", cookies);
        h.send(r.body(Full::default()).unwrap()).await.body
    };
    let chosen = |c: &str| format!("__Host-nerofs={ada}; __Host-nerofs-language={c}");
    let pressed = |page: &str, code: &str| {
        page.contains(&format!(
            "value=\"{code}\" lang=\"{code}\" aria-pressed=\"true\""
        ))
    };
    for path in ["/me", "/sign-in"] {
        for (browser, cookie, want, other) in [
            ("it", "", "it", "en"),
            ("en-GB,it;q=0.5", "", "en", "it"),
            ("it", "en", "en", "it"),
            ("en", "it", "it", "en"),
            ("it", "\"><b>", "it", "en"),
            ("it", "EN", "it", "en"),
        ] {
            let page = ask(path, browser, chosen(cookie)).await;
            assert!(page.contains(&format!("<html lang=\"{want}\"")), "{page}");
            assert!(pressed(&page, want) && !pressed(&page, other), "{page}");
        }
    }
    // On one's own page, and before anybody is known.
    for (path, token, back) in [
        ("/me/language", ada.as_str(), "/me#look"),
        ("/sign-in/language", "", "/sign-in?to=%2Fspace"),
    ] {
        for (sent, kept) in [("it", Some("it")), ("en", Some("en")), ("%22x%0D%0A", None)] {
            let form = format!("language={sent}&to=%2Fspace");
            let got = h.post(path, token, &form).await;
            assert_eq!((got.status, got.location.as_str()), (303, back));
            let want = kept.map(|k| {
                format!("__Host-nerofs-language={k}; Max-Age=31536000; Path=/; Secure; HttpOnly; SameSite=Strict")
            });
            assert_eq!(got.cookie, want);
        }
    }
    let got = h.post("/me/language", "nobody", "language=it").await;
    assert_eq!(got.location, "/sign-in?not-done");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_theme_is_saved_by_its_own_button() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let page = h.get("/me", &ada).await.body;
    let form = page.split("action=\"/me/colours\"").nth(1).unwrap();
    let form = form.split("</form>").next().unwrap();
    assert!(!form.contains("<input") && !form.contains("Save"), "{form}");
    assert_eq!(
        form.matches("<button type=\"submit\" name=\"theme\"")
            .count(),
        3
    );
    assert_eq!(form.matches("aria-pressed=\"true\"").count(), 1);
    assert!(form.contains("value=\"device\" aria-pressed=\"true\""));
    let dark = format!("{ada}; __Host-nerofs-theme=dark");
    let page = h.get("/me", &dark).await.body;
    assert!(page.contains("value=\"dark\" aria-pressed=\"true\""));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_is_over_is_said_once_and_only_to_whoever_had_one() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let over = "Session expired. Sign in again.";
    // A first visit, and a session that goes on.
    for token in ["", &ada] {
        assert!(!h.get("/sign-in", token).await.body.contains(over));
    }
    let r = Request::get("/sign-in").header("host", HOST);
    let got = h.send(r.body(Full::default()).unwrap()).await;
    assert!(!got.body.contains(over));
    // Whoever signs out has no cookie any more; their other browser has one that is worth nothing.
    let got = h.post("/me/sessions", &ada, "").await;
    assert!(got.cookie.unwrap().starts_with("__Host-nerofs=; Max-Age=0"));
    let got = h.get("/space", &ada).await;
    let page = h.get(&got.location, &ada).await.body;
    assert_eq!(page.matches(over).count(), 1, "{page}");
    // What went wrong now matters more.
    let got = h
        .post("/sign-in", &ada, "name=Ada&password=wrong&code=1")
        .await;
    assert!(!got.body.contains(over) && got.body.contains("role=\"alert\""));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_is_withdrawn_and_pages_say_what_they_are() {
    let h = Home::new(true);
    let ada = h.owner().await;
    let form = format!("name=Bob&role=viewer&uid=&{}", h.proof(0));
    assert_eq!(h.post("/people/invite", &ada, &form).await.status, 200);
    let page = h.get("/people", &ada).await.body;
    assert!(page.contains("aria-label=\"Revoke invitation: Bob\">Revoke invitation<"));
    h.post("/people/cancel", &ada, "name=Bob").await;
    let page = h.get("/people", &ada).await.body;
    assert!(page.contains("revoked the invitation for Bob"), "{page}");
    assert!(!page.to_lowercase().contains("cancel"));

    let page = h.get("/me", &ada).await.body;
    assert!(page.contains("<title>My account · NeroFS</title>"));
    assert!(page.contains("<h1>My account</h1>"));
    assert!(page.contains("aria-current=\"page\">Ada</a>") && page.contains("<dd>Ada</dd>"));
    let got = h.get("/nothing", &ada).await;
    assert_eq!(got.status, 404);
    assert!(got.body.contains("<h1>Page not found</h1>"));
}
