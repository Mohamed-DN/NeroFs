// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! A listening socket, optionally tied to one network interface.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::Instant;

/// Length of the queue of connections the kernel completed and nobody accepted yet.
const BACKLOG: u32 = 1024;
/// How often an interface is checked for having been made again.
const INTERFACE_CHECK: Duration = Duration::from_secs(2);

/// Accepts connections; with an interface, only those that arrive on it.
///
/// The kernel ties the socket to the interface that has the name now. When a tunnel restarts it
/// makes a new one of the same name, and the old socket would never hear anything again, so the
/// socket is then opened anew. An interface that is not there yet is waited for: the other
/// listeners do not depend on it.
pub(crate) struct ListenSocket {
    /// `None` while the interface or its address is missing.
    tcp: Option<TcpListener>,
    address: SocketAddr,
    interface: Option<Bound>,
}

struct Bound {
    name: Arc<str>,
    /// The interface the socket is tied to; 0 is none.
    index: u32,
    /// Kept here, not in the future of `accept`, which is dropped each time a connection ends.
    next_check: Instant,
    /// The last failure to open that was logged: each one is told once, not every two seconds.
    told: Option<io::ErrorKind>,
}

impl Bound {
    fn check_later(&mut self) {
        let now = Instant::now();
        self.next_check = now.checked_add(INTERFACE_CHECK).unwrap_or(now);
    }
}

impl ListenSocket {
    /// Opens the socket. A port of 0 is resolved once and kept, so it needs the interface now.
    pub(crate) fn bind(address: SocketAddr, interface: Option<Arc<str>>) -> io::Result<Self> {
        let Some(name) = interface else {
            let tcp = open(address, None)?;
            return Ok(Self {
                address: tcp.local_addr()?,
                tcp: Some(tcp),
                interface: None,
            });
        };
        // The index is read first: if the interface is replaced in between, the next check sees it.
        let opened = interface_index(&name)
            .and_then(|index| open(address, Some(&name)).map(|tcp| (index, tcp)));
        let (index, tcp) = match opened {
            Ok((index, tcp)) => (index, Some(tcp)),
            Err(e) if address.port() != 0 && not_there_yet(&e) => {
                tracing::warn!(interface = %name, %address, error = %e, "the interface is not ready; the listener opens when it is");
                (0, None)
            }
            Err(e) => return Err(e),
        };
        let mut bound = Bound {
            name,
            index,
            next_check: Instant::now(),
            told: None,
        };
        bound.check_later();
        Ok(Self {
            address: match &tcp {
                Some(tcp) => tcp.local_addr()?,
                None => address,
            },
            tcp,
            interface: Some(bound),
        })
    }

    /// The address asked for, with the port the system chose if that was left to it.
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Whether the socket is open; otherwise it waits for its interface.
    pub(crate) fn is_open(&self) -> bool {
        self.tcp.is_some()
    }

    /// The next connection. Cancel safe, like `TcpListener::accept`.
    pub(crate) async fn accept(&mut self, listener: &str) -> io::Result<(TcpStream, SocketAddr)> {
        loop {
            let next = async {
                match &self.tcp {
                    Some(tcp) => tcp.accept().await,
                    None => std::future::pending().await,
                }
            };
            let Some(bound) = &mut self.interface else {
                return next.await;
            };
            tokio::select! {
                // The check first: a steady stream of connections must not put it off.
                biased;
                () = tokio::time::sleep_until(bound.next_check) => {}
                accepted = next => return accepted,
            }
            bound.check_later();
            let index = match interface_index(&bound.name) {
                Ok(index) => Some(index),
                Err(e) if not_there_yet(&e) => None,
                // Out of descriptors, for example: that says nothing about the interface.
                Err(_) => continue,
            };
            if self.tcp.is_some() && index == Some(bound.index) {
                continue;
            }
            if self.tcp.take().is_some() {
                tracing::warn!(listener, interface = %bound.name, "the interface is gone or was made again; opening the listener anew");
            }
            let Some(index) = index else { continue };
            match open(self.address, Some(&bound.name)) {
                Ok(tcp) => {
                    bound.index = index;
                    bound.told = None;
                    self.tcp = Some(tcp);
                    tracing::info!(listener, interface = %bound.name, address = %self.address, "listening on the interface");
                }
                Err(e) if not_there_yet(&e) || bound.told == Some(e.kind()) => {}
                Err(e) => {
                    bound.told = Some(e.kind());
                    tracing::error!(listener, interface = %bound.name, address = %self.address, error = %e, "the listener cannot open; trying again every 2 s");
                }
            }
        }
    }
}

/// Whether `e` says that the interface, or its address, does not exist now.
#[cfg(target_os = "linux")]
fn not_there_yet(e: &io::Error) -> bool {
    use rustix::io::Errno;
    e.raw_os_error()
        .map(Errno::from_raw_os_error)
        .is_some_and(|e| e == Errno::NODEV || e == Errno::ADDRNOTAVAIL)
}

#[cfg(not(target_os = "linux"))]
fn not_there_yet(_e: &io::Error) -> bool {
    false
}

fn open(address: SocketAddr, interface: Option<&str>) -> io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // As TcpListener::bind does: a restart must not wait for the last connections to time out.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    if let Some(name) = interface {
        bind_device(&socket, name)?;
    }
    socket.bind(address)?;
    socket.listen(BACKLOG)
}

#[cfg(target_os = "linux")]
fn bind_device(socket: &TcpSocket, name: &str) -> io::Result<()> {
    socket.bind_device(Some(name.as_bytes()))
}

#[cfg(target_os = "linux")]
fn interface_index(name: &str) -> io::Result<u32> {
    let any = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::DGRAM,
        None,
    )?;
    Ok(rustix::net::netdevice::name_to_index(any, name)?)
}

#[cfg(not(target_os = "linux"))]
fn bind_device(_socket: &TcpSocket, _name: &str) -> io::Result<()> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
fn interface_index(_name: &str) -> io::Result<u32> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "a listener can be tied to an interface on Linux only",
    )
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::ListenSocket;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn a_listener_tied_to_an_interface_accepts_and_opens_again() {
        let mut l = ListenSocket::bind("127.0.0.1:0".parse().unwrap(), Some("lo".into())).unwrap();
        let at = l.local_addr();
        let (client, accepted) = tokio::join!(TcpStream::connect(at), l.accept("t"));
        client.unwrap();
        accepted.unwrap();

        // As if the interface had been made again under another index.
        l.interface.as_mut().unwrap().index = u32::MAX;
        let accepting = tokio::spawn(async move { l.accept("t").await.map(|(_, peer)| peer) });
        tokio::time::sleep(super::INTERFACE_CHECK + std::time::Duration::from_millis(500)).await;
        let client = TcpStream::connect(at).await.unwrap();
        let peer = accepting.await.unwrap().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
    }

    #[tokio::test]
    async fn the_check_is_not_put_off_by_calls_that_are_dropped() {
        let mut l = ListenSocket::bind("127.0.0.1:0".parse().unwrap(), Some("lo".into())).unwrap();
        l.interface.as_mut().unwrap().index = u32::MAX;
        // As when connections end one after another in the accept loop.
        for _ in 0..12 {
            let pause = std::time::Duration::from_millis(250);
            let _ = tokio::time::timeout(pause, l.accept("t")).await;
        }
        assert_ne!(l.interface.as_ref().unwrap().index, u32::MAX);
        assert!(l.tcp.is_some());
    }

    #[tokio::test]
    async fn a_missing_interface_is_waited_for_unless_the_port_is_open() {
        let none = Some("no-such-if".into());
        assert!(ListenSocket::bind("127.0.0.1:0".parse().unwrap(), none.clone()).is_err());
        let mut l = ListenSocket::bind("127.0.0.1:20491".parse().unwrap(), none).unwrap();
        assert!(TcpStream::connect(l.local_addr()).await.is_err());
        l.interface.as_mut().unwrap().name = "lo".into();
        let accepting = tokio::spawn(async move { l.accept("t").await.map(|_| ()) });
        tokio::time::sleep(super::INTERFACE_CHECK + std::time::Duration::from_millis(500)).await;
        TcpStream::connect("127.0.0.1:20491").await.unwrap();
        accepting.await.unwrap().unwrap();
    }
}
