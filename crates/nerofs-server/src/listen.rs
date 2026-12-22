// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! A listening socket, optionally tied to one network interface.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// Length of the queue of connections the kernel completed and nobody accepted yet.
const BACKLOG: u32 = 1024;
/// How often an interface is checked for having been made again.
const INTERFACE_CHECK: Duration = Duration::from_secs(2);

/// Accepts connections; with an interface, only those that arrive on it.
///
/// The kernel ties the socket to the interface that has the name now. When a tunnel restarts it
/// makes a new one of the same name, and the old socket would never hear anything again, so the
/// socket is then opened anew.
pub(crate) struct ListenSocket {
    /// `None` while the interface or its address is missing.
    tcp: Option<TcpListener>,
    address: SocketAddr,
    interface: Option<Bound>,
}

struct Bound {
    name: Arc<str>,
    index: u32,
}

impl ListenSocket {
    /// Opens the socket. A port of 0 is resolved once and kept.
    pub(crate) fn bind(address: SocketAddr, interface: Option<Arc<str>>) -> io::Result<Self> {
        // The index is read first: if the interface is replaced in between, the next check sees it.
        let interface = match interface {
            Some(name) => Some(Bound {
                index: interface_index(&name)?,
                name,
            }),
            None => None,
        };
        let tcp = open(address, interface.as_ref().map(|b| &*b.name))?;
        Ok(Self {
            address: tcp.local_addr()?,
            tcp: Some(tcp),
            interface,
        })
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as TcpListener::local_addr"
    )]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }

    /// The next connection. Cancel safe, like `TcpListener::accept`.
    pub(crate) async fn accept(&mut self, listener: &str) -> io::Result<(TcpStream, SocketAddr)> {
        loop {
            let Some(bound) = &mut self.interface else {
                return match &self.tcp {
                    Some(tcp) => tcp.accept().await,
                    None => std::future::pending().await,
                };
            };
            if let Some(tcp) = &self.tcp {
                tokio::select! {
                    accepted = tcp.accept() => return accepted,
                    () = tokio::time::sleep(INTERFACE_CHECK) => {}
                }
            } else {
                tokio::time::sleep(INTERFACE_CHECK).await;
            }
            let index = interface_index(&bound.name).ok();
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
                    self.tcp = Some(tcp);
                    tracing::info!(listener, interface = %bound.name, address = %self.address, "listening again");
                }
                Err(e) => {
                    tracing::debug!(listener, interface = %bound.name, error = %e, "not listening yet");
                }
            }
        }
    }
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
        let at = l.local_addr().unwrap();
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
    async fn an_unknown_interface_is_refused() {
        let e = ListenSocket::bind("127.0.0.1:0".parse().unwrap(), Some("no-such-if".into()));
        assert!(e.is_err());
    }
}
