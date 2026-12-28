// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two positively transferred streams keep target and peer rows alive.

use core::time::Duration;
use std::net::Ipv4Addr;

use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::upstream::BODY;
use super::upstream::Upstream;
use super::upstream::network_error;
use crate::Error;
use crate::MikrotikD;
use crate::Result;

/// Hold a public HTTP transfer through either the proxy or a SOCKS4 handshake.
pub(super) async fn open(guest: &MikrotikD, upstream: &Upstream, socks: bool, marker: u8) -> Result<TcpStream> {
    timeout(Duration::from_secs(10), transfer(guest, upstream, socks, marker))
        .await
        .map_err(|_| Error::Config("owned proxy transfer deadline exceeded".into()))?
}

/// Require actual upstream body bytes before any runtime command is credited.
async fn transfer(guest: &MikrotikD, upstream: &Upstream, socks: bool, marker: u8) -> Result<TcpStream> {
    let mut peer = TcpStream::connect(guest.http_socket()).await.map_err(network_error)?;
    let host: Ipv4Addr = guest.management_host();
    if socks {
        let mut handshake = vec![4, 1];
        handshake.extend_from_slice(&upstream.port().to_be_bytes());
        handshake.extend_from_slice(&host.octets());
        handshake.extend_from_slice(b"audit\0");
        peer.write_all(&handshake).await.map_err(network_error)?;
        let mut response = [0; 8];
        peer.read_exact(&mut response).await.map_err(network_error)?;
        if response[..2] != [0, 90] {
            return Err(Error::Config("owned SOCKS4 connection was not accepted".into()));
        }
    }
    let resource = if socks {
        format!("/audit-{marker}")
    } else {
        format!("http://{host}:{}/audit-{marker}", upstream.port())
    };
    let request = format!(
        "GET {resource} HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n",
        upstream.port()
    );
    peer.write_all(request.as_bytes()).await.map_err(network_error)?;
    let mut received = Vec::new();
    let mut buffer = [0; 1024];
    while !received.ends_with(BODY) {
        let count = peer.read(&mut buffer).await.map_err(network_error)?;
        if count == 0 || received.len() > 8192 {
            return Err(Error::Config(
                "owned proxy response did not contain its public body prefix".into(),
            ));
        }
        received.extend_from_slice(&buffer[..count]);
    }
    if !received.starts_with(b"HTTP/1.1 200 OK\r\n") {
        return Err(Error::Config(
            "owned proxy response status differs from the upstream".into(),
        ));
    }
    Ok(peer)
}
