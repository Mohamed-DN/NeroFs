// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What a shared sign-in says, and whether to believe it (OpenID Connect Core 1.0, RFC 7636, RFC 7638). Only
//! the authorization code with PKCE, and only signatures of the kind ES256. Nothing here talks to anybody.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD as BASE64};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{Role, Time};
use crate::secret::{self, Failed, fingerprint};

/// Our clock and theirs may differ by so much.
const TOLERANCE: Time = 60;
/// How old a proof there may be for somebody who comes in with nothing else.
const FRESH: Time = 300;
/// Keys that are kept.
const MAX_KEYS: usize = 8;
/// Longest text that is kept of what they say about somebody.
const MAX_TEXT: usize = 255;
/// Exactly this; for anything else there is no scope map at NeroID.
const SCOPES: &str = "openid profile email groups offline_access";
/// The groups that mean something here, the highest first. `operator` is not among them, because this page
/// offers no such role, and nothing makes an owner.
const GROUPS: [(&str, Role); 2] = [
    ("nero_nerofs_viewer", Role::Viewer),
    ("nero_nerofs_person", Role::Person),
];

/// A key with which they sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    /// Their label for it. It proves nothing: anybody can give their own key the same one.
    pub kid: String,
    x: String,
    y: String,
}

impl Key {
    fn point(&self) -> Option<[u8; 65]> {
        let mut point = [4; 65];
        let (x, y) = (BASE64.decode(&self.x).ok()?, BASE64.decode(&self.y).ok()?);
        point.get_mut(1..33)?.copy_from_slice(sized(&x)?);
        point.get_mut(33..65)?.copy_from_slice(sized(&y)?);
        Some(point)
    }

    /// What people compare: the hash of the key itself (RFC 7638).
    #[must_use]
    pub fn thumbprint(&self) -> String {
        let text = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            self.x, self.y
        );
        BASE64.encode(digest(&SHA256, text.as_bytes()))
    }
}

fn sized(bytes: &[u8]) -> Option<&[u8; 32]> {
    bytes.try_into().ok()
}

/// A shared sign-in as an owner saw and accepted it. Its keys are not fetched again by themselves: whoever takes
/// over its name or its machine could otherwise be anybody here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// Who signs.
    pub issuer: String,
    /// Our name there.
    pub client: String,
    /// Where browsers are sent.
    pub authorize: String,
    /// Where codes are exchanged.
    pub token: String,
    /// Where tokens are given back.
    pub revoke: Option<String>,
    /// The keys that count.
    pub keys: Vec<Key>,
    /// Whether people who are connected may still use their password here. Owners always may.
    pub passwords: bool,
    /// Which owner accepted it.
    pub by: String,
    /// When.
    pub at: Time,
}

/// Where the keys are, and the rest of what discovery says.
pub struct Discovered {
    /// Without keys yet.
    pub connection: Connection,
    /// Where the keys are.
    pub keys: String,
}

/// `https://name` or `https://name:port` of an address, if it has nothing before the name.
#[must_use]
pub fn origin(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let name = rest.get(..end)?;
    let fine = |b: u8| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b);
    (!name.is_empty() && name.bytes().all(fine)).then(|| url.get(.."https://".len() + end))?
}

/// Reads the discovery document of `issuer`.
///
/// # Errors
///
/// A sentence for the log.
pub fn discovered(issuer: &str, client: &str, text: &[u8]) -> Result<Discovered, String> {
    #[derive(Deserialize)]
    struct Document {
        issuer: String,
        authorization_endpoint: String,
        token_endpoint: String,
        jwks_uri: String,
        revocation_endpoint: Option<String>,
    }
    let d: Document = serde_json::from_slice(text).map_err(|e| format!("discovery: {e}"))?;
    if d.issuer != issuer {
        return Err("discovery: it is the document of another issuer".to_owned());
    }
    let home = origin(issuer).ok_or("the issuer is not an https address")?;
    let all = [&d.authorization_endpoint, &d.token_endpoint, &d.jwks_uri];
    for url in all.into_iter().chain(&d.revocation_endpoint) {
        let plain = url.bytes().all(|b| b.is_ascii_graphic()) && !url.contains(['#', '"', '\\']);
        if !plain || origin(url) != Some(home) {
            return Err("discovery: an address leads away from the issuer".to_owned());
        }
    }
    Ok(Discovered {
        connection: Connection {
            issuer: d.issuer,
            client: client.to_owned(),
            authorize: d.authorization_endpoint,
            token: d.token_endpoint,
            revoke: d.revocation_endpoint,
            keys: Vec::new(),
            passwords: false,
            by: String::new(),
            at: 0,
        },
        keys: d.jwks_uri,
    })
}

/// Reads the list of keys and takes those that we can use.
///
/// # Errors
///
/// If there is none, too many, or two with one name.
pub fn keys(text: &[u8]) -> Result<Vec<Key>, String> {
    let all: Value = serde_json::from_slice(text).map_err(|e| format!("keys: {e}"))?;
    let all = all.get("keys").and_then(Value::as_array);
    let mut found: Vec<Key> = Vec::new();
    for k in all.into_iter().flatten() {
        let text = |name: &str| k.get(name).and_then(Value::as_str);
        let ours = text("kty") == Some("EC")
            && text("crv") == Some("P-256")
            && text("alg").is_none_or(|a| a == "ES256")
            && text("use").is_none_or(|u| u == "sig");
        let (true, Some(kid), Some(x), Some(y)) = (ours, text("kid"), text("x"), text("y")) else {
            continue;
        };
        let key = Key {
            kid: kid.to_owned(),
            x: x.to_owned(),
            y: y.to_owned(),
        };
        if kid.len() > MAX_TEXT || key.point().is_none() || found.iter().any(|f| f.kid == kid) {
            return Err("keys: one is damaged or is there twice".to_owned());
        }
        found.push(key);
    }
    if found.is_empty() || found.len() > MAX_KEYS {
        return Err("keys: there must be 1 to 8 of the kind ES256".to_owned());
    }
    Ok(found)
}

/// Why something they signed, or seem to have signed, does not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// It is not signed with a key that an owner accepted.
    Key,
    /// It is damaged, too old, or meant for somebody or something else.
    Token,
}

/// What they say about somebody, once it is known to be theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// Never changes and is never given to somebody else.
    pub sub: String,
    /// How they are called there. Only to show: it can change.
    pub name: String,
    /// The highest role that their groups give here, if any does.
    pub role: Option<Role>,
    /// When they last proved there who they are.
    pub proved: Option<Time>,
}

impl Claims {
    /// Whether they proved who they are after `asked`, and not some time before.
    #[must_use]
    pub fn fresh(&self, asked: Time) -> bool {
        self.proved
            .is_some_and(|at| at >= asked.saturating_sub(TOLERANCE))
    }

    /// Whether they proved it at most five minutes before they `began`.
    #[must_use]
    pub fn recent(&self, began: Time) -> bool {
        self.proved
            .is_some_and(|at| at >= began.saturating_sub(FRESH))
    }
}

impl Connection {
    /// A hash of all of it, so that an owner accepts what they saw and nothing else.
    #[must_use]
    pub fn mark(&self) -> String {
        fingerprint(&serde_json::to_vec(self).unwrap_or_default())
    }

    /// Whether exactly these are its keys, in any order.
    #[must_use]
    pub fn has_keys(&self, keys: &[Key]) -> bool {
        self.keys.len() == keys.len() && self.keys.iter().all(|k| keys.contains(k))
    }

    /// Checks an `id_token` for the attempt with this `nonce`.
    ///
    /// # Errors
    ///
    /// [`Bad`].
    pub fn check(&self, token: &str, nonce: &str, now: Time) -> Result<Claims, Bad> {
        #[derive(Deserialize)]
        struct Header {
            alg: String,
            kid: Option<String>,
            crit: Option<Value>,
        }
        #[derive(Deserialize)]
        struct Body {
            iss: String,
            sub: String,
            aud: String,
            azp: Option<String>,
            exp: Time,
            iat: Time,
            nbf: Option<Time>,
            nonce: Option<String>,
            auth_time: Option<Time>,
            preferred_username: Option<String>,
            #[serde(default)]
            groups: Vec<String>,
        }
        let (signed, signature) = token.rsplit_once('.').ok_or(Bad::Token)?;
        let (header, body) = signed.split_once('.').ok_or(Bad::Token)?;
        let part = |text: &str| BASE64.decode(text).map_err(|_| Bad::Token);
        let header: Header = serde_json::from_slice(&part(header)?).map_err(|_| Bad::Token)?;
        if header.alg != "ES256" || header.crit.is_some() {
            return Err(Bad::Token);
        }
        let kid = header.kid.ok_or(Bad::Token)?;
        let key = self.keys.iter().find(|k| k.kid == kid).ok_or(Bad::Key)?;
        let point = key.point().ok_or(Bad::Key)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(signed.as_bytes(), &part(signature)?)
            .map_err(|_| Bad::Key)?;
        let b: Body = serde_json::from_slice(&part(body)?).map_err(|_| Bad::Token)?;
        let fits = b.iss == self.issuer
            && b.aud == self.client
            && b.azp.is_none_or(|a| a == self.client)
            && b.nonce.as_deref() == Some(nonce)
            && b.exp.saturating_add(TOLERANCE) > now
            && b.iat.saturating_sub(TOLERANCE) <= now
            && b.nbf.is_none_or(|t| t.saturating_sub(TOLERANCE) <= now)
            && (1..=MAX_TEXT).contains(&b.sub.len());
        if !fits {
            return Err(Bad::Token);
        }
        // With the domain, so that a group of another place with the same name is not ours.
        let domain = origin(&self.issuer)
            .and_then(|o| o.strip_prefix("https://"))
            .and_then(|o| o.split(':').next())
            .unwrap_or_default();
        let has = |group: &str| b.groups.iter().any(|g| *g == format!("{group}@{domain}"));
        let role = GROUPS.into_iter().find(|(group, _)| has(group));
        let name = b.preferred_username.unwrap_or_default();
        Ok(Claims {
            sub: b.sub,
            name: name.split('@').next().unwrap_or_default().to_owned(),
            role: role.map(|(_, r)| r),
            proved: b.auth_time,
        })
    }
}

/// The secrets of one attempt to sign in.
#[derive(Clone)]
pub struct Secrets {
    /// Comes back with the browser.
    pub state: String,
    /// Comes back inside what they sign.
    pub nonce: String,
    /// Proves at the exchange that the attempt is ours.
    pub verifier: String,
}

impl Secrets {
    /// New ones, of 256 random bits each.
    ///
    /// # Errors
    ///
    /// As [`secret::random`].
    pub fn new() -> Result<Self, Failed> {
        let one = || Ok(BASE64.encode(secret::random::<32>()?));
        Ok(Self {
            state: one()?,
            nonce: one()?,
            verifier: one()?,
        })
    }

    /// Where the browser goes for this attempt. `again` asks them to prove who they are, also if they are signed
    /// in there. That can be taken out on the way, so [`Claims::fresh`] is what counts.
    #[must_use]
    pub fn address(&self, c: &Connection, back: &str, again: bool) -> String {
        let challenge = BASE64.encode(digest(&SHA256, self.verifier.as_bytes()));
        let mut fields = vec![
            ("response_type", "code"),
            ("client_id", &c.client),
            ("redirect_uri", back),
            ("scope", SCOPES),
            ("state", &self.state),
            ("nonce", &self.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        if again {
            fields.push(("prompt", "login"));
        }
        let query = form(&fields);
        let glue = if c.authorize.contains('?') { '&' } else { '?' };
        format!("{}{glue}{query}", c.authorize)
    }
}

fn encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Names and values as a form or a query.
#[must_use]
pub fn form(fields: &[(&str, &str)]) -> String {
    let all: Vec<_> = fields
        .iter()
        .map(|(k, v)| format!("{}={}", encoded(k), encoded(v)))
        .collect();
    all.join("&")
}

/// The header with which we say who we are (RFC 6749, section 2.3.1).
#[must_use]
pub fn basic(client: &str, secret: &str) -> String {
    let both = format!("{}:{}", encoded(client), encoded(secret));
    format!("Basic {}", BASE64_STANDARD.encode(both))
}

/// What comes back for a code or for a refresh token.
#[derive(Deserialize)]
pub struct Tokens {
    /// Who it is, signed.
    pub id_token: String,
    /// Works once, and brings the next one.
    pub refresh_token: String,
}

#[cfg(test)]
pub(crate) mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::json;

    use super::*;

    const ISSUER: &str = "https://iam.example.org/oauth2/openid/nerofs";

    pub(crate) fn pair() -> EcdsaKeyPair {
        EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
    }

    fn jwk(kid: &str, pair: &EcdsaKeyPair) -> Value {
        let p = pair.public_key().as_ref();
        json!({"kid": kid, "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
               "x": BASE64.encode(&p[1..33]), "y": BASE64.encode(&p[33..65])})
    }

    fn sign(header: &Value, body: &Value, pair: &EcdsaKeyPair) -> String {
        let part = |v: &Value| BASE64.encode(v.to_string());
        let signed = format!("{}.{}", part(header), part(body));
        let s = pair.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
        format!("{signed}.{}", BASE64.encode(s))
    }

    fn document() -> Value {
        json!({"issuer": ISSUER, "authorization_endpoint": "https://iam.example.org/ui/oauth2",
               "token_endpoint": "https://iam.example.org/oauth2/token",
               "jwks_uri": "https://iam.example.org/keys"})
    }

    pub(crate) fn connection(pair: &EcdsaKeyPair) -> Connection {
        let d = discovered(ISSUER, "nerofs", document().to_string().as_bytes()).unwrap();
        let list = json!({"keys": [{"kty": "RSA", "kid": "r"}, jwk("k1", pair)]});
        Connection {
            keys: keys(list.to_string().as_bytes()).unwrap(),
            ..d.connection
        }
    }

    fn body() -> Value {
        json!({"iss": ISSUER, "sub": "s-1", "aud": "nerofs", "exp": 1900, "iat": 1000, "nbf": 1000,
               "nonce": "n", "azp": "nerofs", "preferred_username": "vera@iam.example.org",
               "groups": ["9feec61e", "nero_nerofs_viewer@iam.example.org"]})
    }

    #[test]
    fn only_what_they_signed_for_us_and_this_attempt_counts() {
        let (theirs, foreign) = (pair(), pair());
        let c = connection(&theirs);
        let header = json!({"alg": "ES256", "kid": "k1", "typ": "JWT"});
        let good = sign(&header, &body(), &theirs);
        let claims = c.check(&good, "n", 1000).unwrap();
        assert_eq!((claims.sub.as_str(), claims.name.as_str()), ("s-1", "vera"));
        assert_eq!(claims.role, Some(Role::Viewer));
        // The clocks may differ by a minute.
        assert!(c.check(&good, "n", 1959).is_ok() && c.check(&good, "n", 940).is_ok());
        assert_eq!(c.check(&good, "n", 1960), Err(Bad::Token));
        assert_eq!(c.check(&good, "n", 939), Err(Bad::Token));
        assert_eq!(c.check(&good, "other", 1000), Err(Bad::Token));

        for (name, value) in [
            (
                "iss",
                json!("https://iam.example.org/oauth2/openid/neronet"),
            ),
            ("aud", json!("neronet")),
            ("aud", json!(["nerofs", "neronet"])),
            ("azp", json!("neronet")),
            ("sub", json!("")),
            ("sub", Value::Null),
            ("nonce", Value::Null),
            ("exp", Value::Null),
            ("iat", json!(5000)),
            ("nbf", json!(5000)),
        ] {
            let mut b = body();
            b[name] = value.clone();
            let t = sign(&header, &b, &theirs);
            assert_eq!(c.check(&t, "n", 1000), Err(Bad::Token), "{name} {value}");
        }
        // Their label on a foreign key is worth nothing.
        assert_eq!(
            c.check(&sign(&header, &body(), &foreign), "n", 1000),
            Err(Bad::Key)
        );
        for (header, want) in [
            (json!({"alg": "ES256", "kid": "k2"}), Bad::Key),
            (json!({"alg": "ES256"}), Bad::Token),
            (json!({"alg": "none", "kid": "k1"}), Bad::Token),
            (json!({"alg": "HS256", "kid": "k1"}), Bad::Token),
            (
                json!({"alg": "ES256", "kid": "k1", "crit": ["b64"]}),
                Bad::Token,
            ),
        ] {
            let t = sign(&header, &body(), &theirs);
            assert_eq!(c.check(&t, "n", 1000), Err(want), "{header}");
        }
        let (signed, signature) = good.rsplit_once('.').unwrap();
        let more = BASE64.encode(body().to_string().replace("viewer", "person"));
        let (head, _) = signed.split_once('.').unwrap();
        for bad in [
            String::new(),
            "a.b".into(),
            format!("{signed}."),
            format!("{signed}.{signature}="),
            format!("{head}.{more}.{signature}"),
        ] {
            assert!(c.check(&bad, "n", 1000).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_our_groups_give_a_role_and_none_makes_an_owner() {
        let theirs = pair();
        let c = connection(&theirs);
        let role = |groups: &[&str]| {
            let mut b = body();
            b["groups"] = json!(groups);
            let t = sign(&json!({"alg": "ES256", "kid": "k1"}), &b, &theirs);
            c.check(&t, "n", 1000).unwrap().role
        };
        let (viewer, person) = (
            "nero_nerofs_viewer@iam.example.org",
            "nero_nerofs_person@iam.example.org",
        );
        assert_eq!(role(&[person]), Some(Role::Person));
        assert_eq!(role(&[person, viewer]), Some(Role::Viewer));
        for none in [
            &[][..],
            &[
                "nero_owners@iam.example.org",
                "nero_nerofs_owner@iam.example.org",
            ],
            &["nero_nerofs_operator@iam.example.org"],
            &["nero_neronet_admin@iam.example.org", "nero_nerofs_viewer"],
            &[
                "nero_nerofs_viewer@evil.example.org",
                " nero_nerofs_viewer@iam.example.org",
            ],
        ] {
            assert_eq!(role(none), None, "{none:?}");
        }
    }

    #[test]
    fn discovery_and_keys_that_lead_elsewhere_are_refused() {
        for (name, value) in [
            ("issuer", "https://iam.example.org/oauth2/openid/neronet"),
            ("token_endpoint", "https://evil.example.org/token"),
            ("token_endpoint", "http://iam.example.org/token"),
            (
                "token_endpoint",
                "https://iam.example.org.evil.example/token",
            ),
            ("jwks_uri", "https://iam.example.org@evil.example/keys"),
            ("jwks_uri", "https://iam.example.org:444/keys"),
            ("authorization_endpoint", "https://iam.example.org/a\r\nb"),
            ("revocation_endpoint", "https://evil.example.org/revoke"),
        ] {
            let mut d = document();
            d[name] = json!(value);
            let d = d.to_string();
            assert!(
                discovered(ISSUER, "nerofs", d.as_bytes()).is_err(),
                "{name} {value}"
            );
        }
        let k = jwk("k1", &pair());
        let mut short = k.clone();
        short["x"] = json!("AAAA");
        for bad in [
            json!({}),
            json!({"keys": []}),
            json!({"keys": [{"kty": "oct", "kid": "k1", "k": "AAAA"}]}),
            json!({"keys": [short]}),
            json!({"keys": [k, k]}),
        ] {
            assert!(keys(bad.to_string().as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_hash_of_a_key_and_the_header_are_those_of_the_standards() {
        // The example key of RFC 7517, appendix A.1; its hash made with another program (Python, hashlib).
        let key = Key {
            kid: "1".into(),
            x: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4".into(),
            y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM".into(),
        };
        assert!(key.point().is_some());
        assert_eq!(
            key.thumbprint(),
            "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"
        );
        assert_eq!(basic("nerofs", "a b:c"), "Basic bmVyb2ZzOmElMjBiJTNBYw==");
        let s = Secrets {
            state: "s".into(),
            nonce: "n".into(),
            // RFC 7636, appendix B.
            verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into(),
        };
        let url = s.address(
            &connection(&pair()),
            "https://nas.example.org:9443/oidc/callback",
            false,
        );
        assert!(
            url.contains("&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&"),
            "{url}"
        );
        assert!(
            url.starts_with("https://iam.example.org/ui/oauth2?response_type=code&client_id=nerofs&redirect_uri=https%3A%2F%2Fnas.example.org%3A9443%2Foidc%2Fcallback&scope=openid%20profile%20email%20groups%20offline_access&"),
            "{url}"
        );
    }
}
