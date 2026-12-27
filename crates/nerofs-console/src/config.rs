// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The configuration of the page, `/etc/nerofs/console.toml`. It holds no secret.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use jiff::tz::TimeZone;
use serde::Deserialize;

use crate::names;
use crate::oidc;
use crate::text::Lang;

/// Largest file that is read.
const MAX_BYTES: u64 = 256 * 1024;

/// A validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Where the page listens.
    pub listen: SocketAddr,
    /// The names and addresses under which browsers may ask for it, in lower case and without a port.
    pub hosts: Vec<String>,
    /// From where a browser may connect. Everybody else is closed before a byte is read.
    pub networks: Vec<Network>,
    /// A second door for a name on the internet; `None` unless somebody asked for it.
    pub public: Option<Public>,
    /// A shared sign-in beside the one of this page; `None` unless somebody asked for it.
    pub login: Option<Login>,
    /// The view socket of the server.
    pub server: PathBuf,
    /// Where the page keeps accounts, history and its log.
    pub state_dir: PathBuf,
    /// Certificate chain and key; without them the page makes its own.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// The time zone of the clock on the page.
    pub zone: TimeZone,
    /// The language for a browser that asks for none of ours.
    pub language: Lang,
    /// Names of the people by uid.
    pub names: BTreeMap<u32, String>,
    /// Where people open their files, `smb://host/share`; the page then says how.
    pub files: Option<String>,
    /// For how many days the server for SMB keeps what somebody deletes. Only an administrator can say so: the
    /// page has no way to know it.
    pub deleted_days: Option<u16>,
    /// The socket of the server for old versions (`[admin] versions_socket`). Without it nobody is offered any.
    pub versions: Option<PathBuf>,
    /// The socket of the server for the record of who changed what (`[audit] socket`). Without it the page says how to
    /// turn it on.
    pub audit: Option<PathBuf>,
}

/// The door behind a Cloudflare tunnel. It is a Unix socket, because on a port of this machine every program
/// here could pretend to be the tunnel and make up the addresses of visitors.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Public {
    /// The one name under which browsers ask for it.
    pub host: String,
    /// Where the tunnel connects.
    #[serde(default = "public_socket")]
    pub socket: PathBuf,
}

/// The shared sign-in of the products of the house (NeroID, or another server for OpenID Connect that follows
/// the same rules). This only names it: it counts once an owner has turned it on in the page.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    /// How it is called on the page.
    #[serde(default = "login_name")]
    pub name: String,
    /// Who signs there.
    pub issuer: String,
    /// Our name there.
    #[serde(default = "login_client")]
    pub client_id: String,
    /// The file with the secret that it gave us.
    #[serde(default = "login_secret")]
    pub secret_file: PathBuf,
    /// The authorities whose certificates count there.
    #[serde(default = "login_authorities")]
    pub ca_file: PathBuf,
    /// Its address, for a machine that may ask no name server. The certificate must still be for the name.
    pub server: Option<SocketAddr>,
    /// The address of this page at which the browser comes back: `https://`, one of `hosts`, and the port.
    pub page: String,
}

impl Login {
    /// Where the browser comes back. The shared sign-in has to know it letter by letter.
    #[must_use]
    pub fn back(&self) -> String {
        format!("{}/oidc/callback", self.page)
    }

    fn check(&self, hosts: &[String]) -> Result<(), String> {
        let shown = !self.name.trim().is_empty()
            && self.name.chars().count() <= 32
            && !self.name.chars().any(char::is_control);
        if !shown {
            return Err("login: name must have 1 to 32 letters".to_owned());
        }
        let plain =
            self.issuer.bytes().all(|b| b.is_ascii_graphic()) && !self.issuer.contains(['?', '#']);
        if !plain || self.issuer.ends_with('/') || oidc::origin(&self.issuer).is_none() {
            return Err(format!(
                "login: issuer \"{}\" is not an address such as https://iam.example.org/oauth2/openid/nerofs",
                self.issuer
            ));
        }
        if self.client_id.is_empty() || !self.client_id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("login: client_id is not a name".to_owned());
        }
        let host = oidc::origin(&self.page)
            .filter(|o| *o == self.page)
            .and_then(|o| o.strip_prefix("https://"))
            .map(|h| h.split(':').next().unwrap_or_default());
        if !host.is_some_and(|h| hosts.iter().any(|known| known == h)) {
            return Err(format!(
                "login: page \"{}\" must be https://, one of `hosts` in small letters, and the port, with nothing after it",
                self.page
            ));
        }
        for path in [&self.secret_file, &self.ca_file] {
            if !path.is_absolute() {
                return Err("login: secret_file and ca_file must be absolute paths".to_owned());
            }
        }
        Ok(())
    }
}

fn login_name() -> String {
    names::LOGIN.to_owned()
}

fn login_client() -> String {
    "nerofs".to_owned()
}

fn login_secret() -> PathBuf {
    "/etc/nerofs/console-login.secret".into()
}

fn login_authorities() -> PathBuf {
    "/etc/ssl/certs/ca-certificates.crt".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    listen: SocketAddr,
    hosts: Vec<String>,
    networks: Vec<String>,
    public: Option<Public>,
    login: Option<Login>,
    #[serde(default = "server")]
    server: PathBuf,
    #[serde(default = "state_dir")]
    state_dir: PathBuf,
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    time_zone: Option<String>,
    language: Option<String>,
    #[serde(default)]
    names: BTreeMap<String, String>,
    files: Option<String>,
    deleted_days: Option<u16>,
    versions: Option<PathBuf>,
    audit: Option<PathBuf>,
}

/// `smb://host/share`, with nothing in it that a person would have to encode or that hides another server.
fn shares_files(address: &str) -> bool {
    let plain = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    let parts = address
        .strip_prefix("smb://")
        .and_then(|a| a.split_once('/'));
    parts.is_some_and(|(host, share)| plain(host) && plain(share))
}

fn server() -> PathBuf {
    "/run/nerofs-view/view.sock".into()
}

fn public_socket() -> PathBuf {
    "/run/nerofs-public/console.sock".into()
}

fn state_dir() -> PathBuf {
    "/var/lib/nerofs-console".into()
}

/// An address prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    base: IpAddr,
    bits: u8,
}

/// The networks that are never on the internet: this machine, private and link-local ones, and the range
/// that NeroNet and other overlays use.
const PRIVATE: [(IpAddr, u8); 9] = [
    (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
];

fn value(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v4) => (u128::from(v4.to_bits()) << 96, 32),
        IpAddr::V6(v6) => (v6.to_bits(), 128),
    }
}

const fn mask(bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        u128::MAX << (128 - bits as u32)
    }
}

impl Network {
    /// Whether `ip` is in it. An IPv4 address that arrives in IPv6 form counts as IPv4.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let ((base, width), (ip, other)) = (value(self.base), value(ip));
        width == other && (base ^ ip) & mask(self.bits) == 0
    }
}

impl FromStr for Network {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("networks: \"{s}\" is not an address prefix such as 192.168.1.0/24");
        let (base, bits) = s.split_once('/').ok_or_else(bad)?;
        let base: IpAddr = base.parse().map_err(|_| bad())?;
        let bits: u8 = bits.parse().map_err(|_| bad())?;
        let (number, width) = value(base);
        if bits > width || number & !mask(bits) != 0 {
            return Err(bad());
        }
        let network = Self { base, bits };
        let private = PRIVATE
            .iter()
            .any(|(p, n)| bits >= *n && Self { base: *p, bits: *n }.contains(base));
        if !private {
            return Err(format!(
                "networks: {s} is not a private network, and this page must not be open to the internet. Reach it from \
                 home or through {}",
                names::NETWORK
            ));
        }
        Ok(network)
    }
}

impl Config {
    /// Reads and checks the file at `path`.
    ///
    /// # Errors
    ///
    /// A sentence for the administrator.
    pub fn load(path: &Path) -> Result<Self, String> {
        let size = std::fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if size > MAX_BYTES {
            return Err(format!("{} is too long", path.display()));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Checks `text`.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn parse(text: &str) -> Result<Self, String> {
        let f: File = toml::from_str(text).map_err(|e| e.to_string())?;
        let networks: Vec<Network> = f
            .networks
            .iter()
            .map(|n| n.parse())
            .collect::<Result<_, _>>()?;
        if networks.is_empty() {
            return Err("networks: name at least one, or nobody can open the page".to_owned());
        }
        if f.hosts.is_empty() {
            return Err(
                "hosts: name what people type in the browser, such as \"nero-casa.local\""
                    .to_owned(),
            );
        }
        for host in &f.hosts {
            let name = !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b));
            if !name && host.parse::<IpAddr>().is_err() {
                return Err(format!(
                    "hosts: \"{host}\" is not a name or an address (leave the port out)"
                ));
            }
        }
        let mut public = f.public;
        if let Some(p) = &mut public {
            p.host.make_ascii_lowercase();
            let name = p.host.contains('.')
                && p.host.parse::<IpAddr>().is_err()
                && p.host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b));
            if !name {
                return Err(format!(
                    "public: \"{}\" is not a name on the internet such as nerofs.example.org",
                    p.host
                ));
            }
            if f.hosts.iter().any(|h| h.eq_ignore_ascii_case(&p.host)) {
                return Err(format!(
                    "public: {} must not be in `hosts` too: each name has one door",
                    p.host
                ));
            }
            if !p.socket.is_absolute() {
                return Err("public: socket must be an absolute path".to_owned());
            }
        }
        let hosts: Vec<String> = f.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
        if let Some(login) = &f.login {
            login.check(&hosts)?;
        }
        for (key, path) in [("server", &f.server), ("state_dir", &f.state_dir)] {
            if !path.is_absolute() {
                return Err(format!("{key} must be an absolute path"));
            }
        }
        if f.deleted_days.is_some_and(|d| d == 0 || f.files.is_none()) {
            return Err("deleted_days: at least 1, and only together with files".to_owned());
        }
        if f.versions.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err("versions must be an absolute path".to_owned());
        }
        if f.audit.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err("audit must be an absolute path".to_owned());
        }
        let tls = match (f.certificate, f.key) {
            (Some(c), Some(k)) => Some((c, k)),
            (None, None) => None,
            _ => return Err("certificate and key belong together".to_owned()),
        };
        let language = match f.language.as_deref() {
            None | Some("en") => Lang::En,
            Some("it") => Lang::It,
            Some(other) => {
                return Err(format!(
                    "language: \"{other}\" is not one of \"it\", \"en\""
                ));
            }
        };
        let zone = match f.time_zone {
            None => TimeZone::system(),
            Some(name) => TimeZone::get(&name).map_err(|e| format!("time_zone: {e}"))?,
        };
        let mut names = BTreeMap::new();
        for (uid, name) in f.names {
            let uid = uid
                .parse()
                .map_err(|_| format!("names: \"{uid}\" is not the number of a user"))?;
            names.insert(uid, name);
        }
        if f.files.as_deref().is_some_and(|a| !shares_files(a)) {
            return Err("files: write it as smb://host/share".to_owned());
        }
        Ok(Self {
            listen: f.listen,
            hosts: f.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
            networks,
            public,
            login: f.login,
            server: f.server,
            state_dir: f.state_dir,
            tls,
            zone,
            language,
            names,
            files: f.files,
            deleted_days: f.deleted_days,
            versions: f.versions,
            audit: f.audit,
        })
    }

    /// Whether a browser at `ip` may connect.
    #[must_use]
    pub fn admits(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|n| n.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "listen = \"192.168.1.10:9470\"\nhosts = [\"Nero.local\", \"192.168.1.10\"]\nnetworks = [\"192.168.1.0/24\", \"100.64.0.0/10\"]\n";

    #[test]
    fn the_example_is_valid() {
        let c = Config::parse(include_str!("../../../config/console.example.toml")).unwrap();
        assert_eq!(c.server, server());
        assert_eq!(c.state_dir, state_dir());
    }

    #[test]
    fn the_address_of_the_files_is_one_that_can_be_typed() {
        for (address, good) in [
            ("smb://fs.example.org/NeroFS", true),
            ("smb://192.168.1.10/family", true),
            ("https://fs.example.org/NeroFS", false),
            ("smb://fs.example.org", false),
            ("smb://user@fs.example.org/x", false),
            ("smb://fs.example.org/a b", false),
            ("smb://fs.example.org/", false),
        ] {
            let c = Config::parse(&format!("{GOOD}files = \"{address}\"\n"));
            assert_eq!(c.is_ok(), good, "{address}");
        }
    }

    #[test]
    fn the_bin_is_named_only_with_its_place_and_time() {
        let files = "files = \"smb://nero.local/x\"\n";
        for (more, good) in [
            (format!("{files}deleted_days = 30\n"), true),
            (format!("{files}deleted_days = 0\n"), false),
            ("deleted_days = 30\n".to_owned(), false),
        ] {
            assert_eq!(
                Config::parse(&format!("{GOOD}{more}")).is_ok(),
                good,
                "{more}"
            );
        }
    }

    #[test]
    fn only_the_named_private_networks_come_in() {
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.hosts, ["nero.local", "192.168.1.10"]);
        for (ip, yes) in [
            ("192.168.1.7", true),
            ("::ffff:192.168.1.7", true),
            ("192.168.2.7", false),
            ("100.127.0.1", true),
            ("100.128.0.1", false),
            ("8.8.8.8", false),
            ("::1", false),
        ] {
            assert_eq!(c.admits(ip.parse().unwrap()), yes, "{ip}");
        }
    }

    #[test]
    fn a_public_name_is_asked_for_and_has_a_door_of_its_own() {
        assert!(Config::parse(GOOD).unwrap().public.is_none());
        let with = |table: &str| Config::parse(&format!("{GOOD}[public]\n{table}\n"));
        let p = with("host = \"NeroFS.example.org\"")
            .unwrap()
            .public
            .unwrap();
        assert_eq!(
            (p.host.as_str(), p.socket),
            ("nerofs.example.org", public_socket())
        );
        for bad in [
            "",
            "host = \"\"",
            "host = \"nero\"",
            "host = \"1.2.3.4\"",
            "host = \"a.example.org:443\"",
            "host = \"NERO.local\"",
            "host = \"a.example.org\"\nsocket = \"x\"",
            "host = \"a.example.org\"\nport = 1",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_shared_sign_in_is_asked_for_and_leads_back_to_this_page() {
        assert!(Config::parse(GOOD).unwrap().login.is_none());
        let with = |table: &str| Config::parse(&format!("{GOOD}[login]\n{table}\n"));
        let issuer = "issuer = \"https://iam.example.org/oauth2/openid/nerofs\"";
        let page = "page = \"https://nero.local:9443\"";
        let l = with(&format!("{issuer}\n{page}")).unwrap().login.unwrap();
        assert_eq!(l.back(), "https://nero.local:9443/oidc/callback");
        assert_eq!(
            (l.name.as_str(), l.client_id.as_str()),
            ("NeroID", "nerofs")
        );
        for bad in [
            issuer.to_owned(),
            page.to_owned(),
            format!("{issuer}\npage = \"https://nero.local:9443/\""),
            format!("{issuer}\npage = \"http://nero.local:9443\""),
            format!("{issuer}\npage = \"https://other.example.org:9443\""),
            format!("issuer = \"http://iam.example.org/x\"\n{page}"),
            format!("issuer = \"https://iam.example.org/x/\"\n{page}"),
            format!("issuer = \"https://a@iam.example.org/x\"\n{page}"),
            format!("{issuer}\n{page}\nname = \"\""),
            format!("{issuer}\n{page}\nclient_id = \"a b\""),
            format!("{issuer}\n{page}\nsecret_file = \"x\""),
            format!("{issuer}\n{page}\nserver = \"iam.example.org\""),
            format!("{issuer}\n{page}\nsecret = \"x\""),
        ] {
            assert!(with(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_configuration_that_would_open_the_page_to_the_internet_is_refused() {
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "8.8.8.0/24",
            "192.0.0.0/8",
            "2001:db8::/32",
            "172.0.0.0/8",
            "fe00::/7",
        ] {
            let text = GOOD.replace("192.168.1.0/24", bad);
            assert!(
                Config::parse(&text).unwrap_err().contains("internet"),
                "{bad}"
            );
        }
        for (from, to) in [
            ("192.168.1.0/24", "192.168.1.1/24"),
            ("192.168.1.0/24", "192.168.1.0/33"),
            ("192.168.1.0/24", "home"),
            ("Nero.local", "nero.local:9470"),
            ("Nero.local", ""),
            ("hosts", "host"),
            ("hosts", "certificate = \"/a\"\nhosts"),
            ("hosts", "language = \"xx\"\nhosts"),
            ("hosts", "state_dir = \"a\"\nhosts"),
        ] {
            assert!(Config::parse(&GOOD.replacen(from, to, 1)).is_err(), "{to}");
        }
    }
}
