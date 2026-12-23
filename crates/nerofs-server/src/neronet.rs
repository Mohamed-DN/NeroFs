// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Who is calling, from the NeroNet node on this host (`docs/NERONET_INTEGRATION.md`).
//!
//! One task keeps the node's table of devices, read from its whois socket. The accept path only
//! looks an address up in it. Everything uncertain is a refusal: no table, a node that does not
//! answer or cannot confirm its table, an address that is not there, a device that stands for
//! nobody. A connection already open ends when its device leaves the table or changes hands, and
//! when the node has said nothing for [`Timing::lost`].

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::Result;
use nerofs_core::config::{NeroNetConfig, PersonConfig};
use nerofs_core::net::canonical;
use nerofs_security::{Caller, CallerRefusal, Fabric, Identity, PeerInfo, StaticFabric, ZoneInfo};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The protocol version spoken here.
const VERSION: u32 = 1;
/// Largest line accepted from the node (2000 devices take less than 1 MiB).
const MAX_LINE: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct Timing {
    /// The node sends a line every 2 s; after this long without one it does not count as answering.
    silence: Duration,
    /// Open connections survive a node that is restarted, for this long.
    lost: Duration,
    /// Pause between attempts to connect.
    retry: Duration,
}

const TIMING: Timing = Timing {
    silence: Duration::from_secs(6),
    lost: Duration::from_secs(30),
    retry: Duration::from_secs(1),
};

/// A line from the node; fields not listed are ignored, as its protocol asks.
#[derive(Deserialize)]
struct Line {
    v: u32,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    boot: String,
    #[serde(default)]
    seq: u64,
    /// Missing means unknown, which counts as stale.
    #[serde(default = "yes")]
    stale: bool,
    #[serde(default)]
    devices: Option<Vec<Device>>,
}

const fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct Device {
    #[serde(default)]
    addresses: Option<Vec<String>>,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    person_id: String,
    #[serde(default)]
    forwards: bool,
}

type Table = HashMap<IpAddr, Identity>;

/// What is known now.
#[derive(Debug, Default)]
struct View {
    /// The last table, kept while the node is away.
    table: Table,
    /// Whether the node is connected and has sent its table.
    answering: bool,
    stale: bool,
    last_line: Option<Instant>,
}

impl View {
    /// What the table says about `ip`, whether or not it is current.
    fn entry(&self, ip: IpAddr) -> Identity {
        self.table
            .get(&ip)
            .cloned()
            .unwrap_or(Identity::Refused(CallerRefusal::UnknownDevice))
    }

    /// Who a new peer at `ip` is.
    fn identify(&self, ip: IpAddr, silence: Duration) -> Identity {
        let heard = self.last_line.is_some_and(|at| at.elapsed() <= silence);
        if !self.answering || !heard {
            Identity::Refused(CallerRefusal::NoAnswer)
        } else if self.stale {
            Identity::Refused(CallerRefusal::Stale)
        } else {
            self.entry(ip)
        }
    }
}

/// The zones of the configuration, with the peers of one of them identified by NeroNet.
#[derive(Debug)]
pub(crate) struct NeroNetFabric {
    zones: StaticFabric,
    zone: Arc<str>,
    view: watch::Receiver<View>,
    timing: Timing,
    reader: JoinHandle<()>,
}

impl Drop for NeroNetFabric {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl NeroNetFabric {
    /// Starts reading the node's table. The node may come later: until then the zone's peers are
    /// refused. Needs a Tokio runtime.
    pub(crate) fn start(zones: StaticFabric, config: &NeroNetConfig) -> Result<Self> {
        Self::with_timing(zones, config, TIMING)
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "fails where there are no Unix sockets"
    )]
    fn with_timing(zones: StaticFabric, config: &NeroNetConfig, timing: Timing) -> Result<Self> {
        if cfg!(not(unix)) {
            return Err(nerofs_core::Error::new(
                nerofs_core::ErrorKind::Unsupported,
                "[neronet] needs Unix sockets",
            ));
        }
        let (tx, view) = watch::channel(View::default());
        let people = config
            .people
            .iter()
            .map(|p| (p.id.clone(), p.clone()))
            .collect();
        tracing::info!(
            zone = %config.zone,
            socket = %config.socket.display(),
            interface = %config.interface,
            people = config.people.len(),
            "NeroNet identifies the peers of this zone"
        );
        Ok(Self {
            zones,
            zone: Arc::from(config.zone.as_str()),
            view,
            timing,
            reader: tokio::spawn(follow(config.socket.clone(), people, tx, timing)),
        })
    }
}

impl Fabric for NeroNetFabric {
    fn classify(&self, conn: &PeerInfo) -> ZoneInfo {
        let mut zone = self.zones.classify(conn);
        if zone.name == self.zone {
            // This host itself: any account on it, whatever the node may say about its own address.
            zone.identity = if conn.peer_ip() == canonical(conn.local.ip()) {
                Identity::Refused(CallerRefusal::UnknownDevice)
            } else {
                self.view
                    .borrow()
                    .identify(conn.peer_ip(), self.timing.silence)
            };
        }
        zone
    }

    fn withdrawn(
        &self,
        conn: &PeerInfo,
        zone: &ZoneInfo,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let Identity::Vouched(caller) = &zone.identity else {
            return Box::pin(std::future::pending());
        };
        let (caller, ip) = (Arc::clone(caller), conn.peer_ip());
        let (mut view, lost) = (self.view.clone(), self.timing.lost);
        Box::pin(async move {
            loop {
                let deadline = {
                    let now = view.borrow_and_update();
                    match now.entry(ip) {
                        Identity::Vouched(c)
                            if c.device_key == caller.device_key && c.person == caller.person => {}
                        _ => return,
                    }
                    let Some(deadline) = now.last_line.and_then(|at| at.checked_add(lost)) else {
                        return;
                    };
                    deadline
                };
                if deadline <= Instant::now() {
                    return;
                }
                // `alive` lines move the deadline without waking anybody: look again when it comes.
                if let Ok(Err(_closed)) = tokio::time::timeout_at(deadline, view.changed()).await {
                    return;
                }
            }
        })
    }
}

/// Keeps the view current for as long as somebody looks at it.
async fn follow(
    socket: PathBuf,
    people: HashMap<String, PersonConfig>,
    view: watch::Sender<View>,
    timing: Timing,
) {
    // One line in the log when the node goes away, not one a second.
    let mut told = false;
    loop {
        let end = read_table(&socket, &people, &view, timing).await;
        let was_answering = view.borrow().answering;
        view.send_if_modified(|v| std::mem::take(&mut v.answering));
        if was_answering || !told {
            told = true;
            tracing::warn!(
                socket = %socket.display(),
                reason = %end,
                "NeroNet does not answer; new connections from its zone are refused"
            );
        }
        tokio::time::sleep(timing.retry).await;
    }
}

fn bad(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// One connection to the node; returns why it ended.
async fn read_table(
    socket: &Path,
    people: &HashMap<String, PersonConfig>,
    view: &watch::Sender<View>,
    timing: Timing,
) -> io::Error {
    let result: io::Result<()> = async {
        let late = |_| io::Error::new(io::ErrorKind::TimedOut, "no line in time");
        let mut stream = tokio::time::timeout(timing.silence, connect(socket))
            .await
            .map_err(late)??;
        stream.write_all(b"{\"v\":1,\"cmd\":\"watch\"}\n").await?;
        let mut reader = BufReader::new(stream);
        let mut have: Option<(String, u64)> = None;
        loop {
            let mut raw = Vec::new();
            let mut limited = (&mut reader).take(MAX_LINE);
            tokio::time::timeout(timing.silence, limited.read_until(b'\n', &mut raw))
                .await
                .map_err(late)??;
            if raw.last() != Some(&b'\n') {
                return Err(if raw.is_empty() {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "closed by the node")
                } else {
                    bad("a line is cut off or too long")
                });
            }
            let line: Line = serde_json::from_slice(&raw).map_err(|e| bad(e.to_string()))?;
            if line.v != VERSION {
                return Err(bad(format!("protocol version {} is not known", line.v)));
            }
            let now = Some(Instant::now());
            match line.kind.as_str() {
                "table" => {
                    let table = build_table(line.devices.unwrap_or_default(), people);
                    let first = have.replace((line.boot, line.seq)).is_none();
                    if first {
                        tracing::info!(devices = table.len(), "NeroNet answers");
                    }
                    view.send_replace(View {
                        table,
                        answering: true,
                        stale: line.stale,
                        last_line: now,
                    });
                }
                "alive" => {
                    if have.as_ref() != Some(&(line.boot, line.seq)) {
                        return Err(bad("the node has a table that was not sent"));
                    }
                    if view.borrow().stale != line.stale {
                        tracing::warn!(stale = line.stale, "NeroNet's table changed state");
                    }
                    view.send_if_modified(|v| {
                        v.stale = line.stale;
                        v.last_line = now;
                        false
                    });
                }
                // A kind added later says nothing about the table.
                _ => {}
            }
        }
    }
    .await;
    result
        .err()
        .unwrap_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))
}

#[cfg(unix)]
async fn connect(socket: &Path) -> io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(socket).await
}

#[cfg(not(unix))]
async fn connect(_socket: &Path) -> io::Result<tokio::io::DuplexStream> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn build_table(devices: Vec<Device>, people: &HashMap<String, PersonConfig>) -> Table {
    let mut table = Table::new();
    for device in devices {
        let identity = identity_of(&device, people);
        for address in device.addresses.unwrap_or_default() {
            let Ok(ip) = address.parse::<IpAddr>() else {
                continue;
            };
            // Two devices on one address: neither can be told from the other.
            table
                .entry(canonical(ip))
                .and_modify(|e| {
                    if *e != identity {
                        *e = Identity::Refused(CallerRefusal::UnknownDevice);
                    }
                })
                .or_insert_with(|| identity.clone());
        }
    }
    table
}

fn identity_of(device: &Device, people: &HashMap<String, PersonConfig>) -> Identity {
    if device.forwards {
        return Identity::Refused(CallerRefusal::Forwards);
    }
    if device.kind != "person" || device.person_id.is_empty() || device.public_key.is_empty() {
        return Identity::Refused(CallerRefusal::NoPerson);
    }
    match people.get(&device.person_id) {
        Some(p) => Identity::Vouched(Arc::new(Caller {
            person: Arc::from(device.person_id.as_str()),
            device: Arc::from(device.node_id.as_str()),
            device_key: Arc::from(device.public_key.as_str()),
            uid: p.uid,
            gid: p.gid,
            groups: Arc::from(p.groups.as_slice()),
        })),
        None => Identity::Refused(CallerRefusal::UnmappedPerson),
    }
}

#[cfg(test)]
#[cfg(unix)]
#[allow(clippy::panic, reason = "a test that fails says why")]
mod tests {
    use std::time::Duration;

    use nerofs_core::config::Config;
    use nerofs_security::{CallerRefusal, Fabric, Identity, PeerInfo, StaticFabric, ZoneInfo};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    use super::{NeroNetFabric, Timing};

    const FAST: Timing = Timing {
        silence: Duration::from_millis(400),
        lost: Duration::from_millis(1200),
        retry: Duration::from_millis(20),
    };
    const ALICE: &str = r#"{"addresses":["100.64.0.5","fd00::5"],"node_id":"laptop","public_key":"K1","kind":"person","person_id":"usr-7"}"#;

    struct Rig {
        _dir: tempfile::TempDir,
        node: UnixListener,
        fabric: NeroNetFabric,
    }

    fn rig() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("whois.sock");
        let config = Config::from_toml_str(&format!(
            "config_version = 2\n\
             [[zone]]\nname = \"mesh\"\ntrusted = true\ncidrs = [\"100.64.0.0/10\", \"fd00::/64\"]\n\
             [[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"192.0.2.0/24\"]\n\
             [neronet]\nzone = \"mesh\"\nsocket = \"{}\"\ninterface = \"nero0\"\n\
             [[neronet.person]]\nid = \"usr-7\"\nuid = 1007\ngid = 107\ngroups = [50]\n",
            socket.display()
        ))
        .unwrap();
        let node = UnixListener::bind(&socket).unwrap();
        let zones = StaticFabric::new(&config.zones).unwrap();
        let fabric =
            NeroNetFabric::with_timing(zones, config.neronet.as_ref().unwrap(), FAST).unwrap();
        Rig {
            _dir: dir,
            node,
            fabric,
        }
    }

    impl Rig {
        /// The next connection of the client, after its request.
        async fn accept(&self) -> UnixStream {
            let (mut stream, _) = self.node.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            assert_eq!(line, "{\"v\":1,\"cmd\":\"watch\"}\n");
            stream
        }

        fn zone(&self, ip: &str) -> ZoneInfo {
            self.fabric.classify(&peer(ip))
        }

        fn refusal(&self, ip: &str) -> Option<CallerRefusal> {
            match self.zone(ip).identity {
                Identity::Refused(why) => Some(why),
                _ => None,
            }
        }

        async fn until(&self, ip: &str, want: Option<CallerRefusal>) {
            let done = async {
                while self.refusal(ip) != want {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(3), done)
                .await
                .unwrap_or_else(|_| panic!("{ip}: {:?}, wanted {want:?}", self.refusal(ip)));
        }
    }

    fn peer(ip: &str) -> PeerInfo {
        PeerInfo::new(
            "100.64.0.1:2049".parse().unwrap(),
            std::net::SocketAddr::new(ip.parse().unwrap(), 700),
        )
    }

    fn table(seq: u64, stale: bool, devices: &str) -> String {
        format!(
            "{{\"v\":1,\"type\":\"table\",\"boot\":\"b\",\"seq\":{seq},\"stale\":{stale},\"new\":1,\"devices\":[{devices}]}}\n"
        )
    }

    fn alive(seq: u64, stale: bool) -> String {
        format!("{{\"v\":1,\"type\":\"alive\",\"boot\":\"b\",\"seq\":{seq},\"stale\":{stale}}}\n")
    }

    async fn send(stream: &mut UnixStream, text: &str) {
        stream.write_all(text.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn only_a_known_person_on_a_known_device_is_vouched_for() {
        let r = rig();
        assert_eq!(r.refusal("100.64.0.5"), Some(CallerRefusal::NoAnswer));
        // Another zone does not depend on the node.
        assert_eq!(r.zone("192.0.2.9").identity, Identity::Claimed);
        assert!(r.zone("203.0.113.1").is_unknown());

        let mut node = r.accept().await;
        let devices = [
            ALICE,
            r#"{"addresses":["100.64.0.6"],"node_id":"srv","public_key":"K2","kind":"none"}"#,
            r#"{"addresses":["100.64.0.7"],"node_id":"x","public_key":"K3","kind":"person","person_id":"usr-9"}"#,
            r#"{"addresses":["100.64.0.8"],"node_id":"gw","public_key":"K4","kind":"person","person_id":"usr-7","forwards":true}"#,
            r#"{"addresses":["100.64.0.9"],"node_id":"y","public_key":"K5","kind":"robot","person_id":"usr-7"}"#,
            r#"{"addresses":["100.64.0.10"],"node_id":"z","kind":"person","person_id":"usr-7"}"#,
            r#"{"addresses":["100.64.0.11","junk"],"node_id":"p","public_key":"K6","kind":"person","person_id":"usr-7"}"#,
            r#"{"addresses":["100.64.0.11"],"node_id":"q","public_key":"K7","kind":"person","person_id":"usr-7"}"#,
            r#"{"node_id":"none"}"#,
            // The address the peers connect to.
            r#"{"addresses":["100.64.0.1"],"node_id":"self","public_key":"K8","kind":"person","person_id":"usr-7"}"#,
        ];
        send(&mut node, &table(1, false, &devices.join(","))).await;
        r.until("100.64.0.5", None).await;
        for ip in ["100.64.0.5", "fd00::5", "::ffff:100.64.0.5"] {
            let Identity::Vouched(c) = r.zone(ip).identity else {
                panic!("{ip} is not vouched for");
            };
            assert_eq!((&*c.person, &*c.device), ("usr-7", "laptop"));
            assert_eq!((c.uid, c.gid, &*c.groups), (1007, 107, &[50][..]));
        }
        for (ip, why) in [
            ("100.64.0.99", CallerRefusal::UnknownDevice),
            ("100.64.0.1", CallerRefusal::UnknownDevice),
            ("100.64.0.6", CallerRefusal::NoPerson),
            ("100.64.0.7", CallerRefusal::UnmappedPerson),
            ("100.64.0.8", CallerRefusal::Forwards),
            ("100.64.0.9", CallerRefusal::NoPerson),
            ("100.64.0.10", CallerRefusal::NoPerson),
            ("100.64.0.11", CallerRefusal::UnknownDevice),
        ] {
            assert_eq!(r.refusal(ip), Some(why), "{ip}");
        }
    }

    #[tokio::test]
    async fn silence_staleness_and_a_missed_table_refuse_new_callers() {
        let r = rig();
        let mut node = r.accept().await;
        send(&mut node, &table(1, false, ALICE)).await;
        r.until("100.64.0.5", None).await;
        send(&mut node, &alive(1, true)).await;
        r.until("100.64.0.5", Some(CallerRefusal::Stale)).await;
        send(&mut node, &alive(1, false)).await;
        r.until("100.64.0.5", None).await;
        // Nothing more: the node counts as gone, and the client connects again.
        r.until("100.64.0.5", Some(CallerRefusal::NoAnswer)).await;
        let mut node = r.accept().await;
        // A line without `stale` is not taken as fresh.
        send(
            &mut node,
            &table(2, false, ALICE).replace("\"stale\":false,", ""),
        )
        .await;
        r.until("100.64.0.5", Some(CallerRefusal::Stale)).await;
        send(&mut node, &table(3, false, ALICE)).await;
        r.until("100.64.0.5", None).await;
        // It names a table that was not sent.
        send(&mut node, &alive(4, false)).await;
        r.until("100.64.0.5", Some(CallerRefusal::NoAnswer)).await;
        // Another protocol version, or no JSON, is no answer either.
        for text in [
            table(1, false, ALICE).replace("\"v\":1", "\"v\":2"),
            "?\n".into(),
        ] {
            let mut node = r.accept().await;
            send(&mut node, &text).await;
            let _next = r.accept().await;
            assert_eq!(r.refusal("100.64.0.5"), Some(CallerRefusal::NoAnswer));
            drop(_next);
        }
    }

    #[tokio::test]
    async fn an_open_connection_ends_with_its_device() {
        for (what, after) in [
            ("removed", String::new()),
            ("another person", ALICE.replace("usr-7", "usr-9")),
            ("another device", ALICE.replace("K1", "K2")),
        ] {
            let r = rig();
            let mut node = r.accept().await;
            send(&mut node, &table(1, false, ALICE)).await;
            r.until("100.64.0.5", None).await;
            let gone = r
                .fabric
                .withdrawn(&peer("100.64.0.5"), &r.zone("100.64.0.5"));
            tokio::pin!(gone);
            // Other changes do not end it.
            let other = ALICE
                .replace("100.64.0.5", "100.64.0.6")
                .replace("fd00::5", "fd00::6");
            send(&mut node, &table(2, false, &format!("{ALICE},{other}"))).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(150), &mut gone)
                    .await
                    .is_err(),
                "{what}"
            );
            send(&mut node, &table(3, false, &after)).await;
            tokio::time::timeout(Duration::from_millis(300), &mut gone)
                .await
                .unwrap_or_else(|_| panic!("{what}: still open"));
        }
    }

    #[tokio::test]
    async fn an_open_connection_survives_a_restart_of_the_node_but_not_its_loss() {
        let r = rig();
        let mut node = r.accept().await;
        send(&mut node, &table(1, false, ALICE)).await;
        r.until("100.64.0.5", None).await;
        let gone = r
            .fabric
            .withdrawn(&peer("100.64.0.5"), &r.zone("100.64.0.5"));
        tokio::pin!(gone);
        drop(node);
        r.until("100.64.0.5", Some(CallerRefusal::NoAnswer)).await;
        let mut node = r.accept().await;
        send(&mut node, &table(1, false, ALICE)).await;
        // Heartbeats alone keep it open for longer than `lost`.
        for _ in 0..10 {
            send(&mut node, &alive(1, false)).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(150), &mut gone)
                    .await
                    .is_err()
            );
        }
        drop(node);
        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(3), &mut gone)
            .await
            .unwrap();
        assert!(start.elapsed() > Duration::from_millis(700));
    }
}
