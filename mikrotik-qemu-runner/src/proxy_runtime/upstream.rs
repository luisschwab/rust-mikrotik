// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned loopback HTTP upstream with deliberately incomplete response bodies.

use core::time::Duration;
use std::io;
use std::net::Ipv4Addr;

use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::Error;
use crate::Result;

/// Public bytes positively witness traffic while the remaining body holds rows alive.
pub(super) const BODY: &[u8] = b"audit-payload";

/// The owner stops and joins this server before restoring guest listeners.
pub(super) struct Upstream {
    /// Kernel-assigned local port, accessed through the guest's local host alias.
    port: u16,
    /// Signal the accepting task to terminate its held responses.
    stop: Option<oneshot::Sender<()>>,
    /// Owned task; dropping a fixture also aborts it and its response tasks.
    task: Option<JoinHandle<Result<()>>>,
}

impl Upstream {
    /// Bind only the local host and keep all connection tasks owned by the server.
    pub(super) async fn start() -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(network_error)?;
        let port = listener.local_addr().map_err(network_error)?.port();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(run(listener, stopped));
        Ok(Self {
            port,
            stop: Some(stop),
            task: Some(task),
        })
    }

    /// Return the assigned port without retaining any request data.
    pub(super) const fn port(&self) -> u16 {
        self.port
    }

    /// Close every held upstream before waiting for `RouterOS` connection cleanup.
    pub(super) async fn finish(mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            // A dropped receiver means the owned task already exited; its result is checked below.
            let _receiver_closed = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.await
                .map_err(|error| Error::Tool(format!("owned upstream task failed: {error}")))??;
        }
        Ok(())
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Any unexpected response-task failure survives alongside fixture errors.
async fn run(listener: TcpListener, mut stopped: oneshot::Receiver<()>) -> Result<()> {
    let mut peers = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            accepted = listener.accept() => {
                let (peer, _) = accepted.map_err(network_error)?;
                peers.spawn(serve(peer));
            }
            completed = peers.join_next(), if !peers.is_empty() => {
                if let Some(result) = completed {
                    result.map_err(|error| Error::Tool(format!("owned upstream response task failed: {error}")))??;
                }
            }
        }
    }
    peers.abort_all();
    while let Some(result) = peers.join_next().await {
        match result {
            Err(error) if error.is_cancelled() => {}
            Err(error) => return Err(Error::Tool(format!("owned upstream response task failed: {error}"))),
            Ok(result) => result?,
        }
    }
    Ok(())
}

/// Send a finite public prefix, then keep the body incomplete until removal or shutdown.
async fn serve(mut peer: TcpStream) -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut headers = Vec::new();
        let mut buffer = [0; 1024];
        while !headers.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = peer.read(&mut buffer).await.map_err(network_error)?;
            if count == 0 {
                return Ok(false);
            }
            headers.extend_from_slice(&buffer[..count]);
            if headers.len() > 8192 {
                return Err(Error::Config(
                    "owned upstream request headers exceeded their bound".into(),
                ));
            }
        }
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nContent-Type: application/octet-stream\r\n\r\n")
            .await
            .map_err(network_error)?;
        peer.write_all(BODY).await.map_err(network_error)?;
        Ok(true)
    })
    .await
    .map_err(|_| Error::Config("owned upstream request deadline exceeded".into()))??;
    let mut buffer = [0; 1024];
    while peer.read(&mut buffer).await.map_err(network_error)? != 0 {}
    Ok(())
}

/// Network errors contain operation context without request or response bytes.
pub(super) fn network_error(source: io::Error) -> Error {
    Error::Io {
        operation: "exercise owned loopback upstream",
        path: None,
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_releases_each_incomplete_response() {
        timeout(Duration::from_secs(5), async {
            let upstream = Upstream::start().await.unwrap();
            let mut peers = Vec::new();
            for _ in 0..2 {
                let mut peer = TcpStream::connect((Ipv4Addr::LOCALHOST, upstream.port()))
                    .await
                    .unwrap();
                peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n").await.unwrap();
                peer.write_all(b"\r\n").await.unwrap();
                let mut response = Vec::new();
                while !response.ends_with(BODY) {
                    response.push(peer.read_u8().await.unwrap());
                    assert!(response.len() < 1024);
                }
                assert!(response.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n"));
                assert!(response.ends_with(&[b"\r\n\r\n".as_slice(), BODY].concat()));
                peers.push(peer);
            }
            upstream.finish().await.unwrap();
            for mut peer in peers {
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn oversized_headers_are_rejected_without_echoing_request_data() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        peer.write_all(&[b'x'; 8193]).await.unwrap();
        let error = serve(stream).await.unwrap_err();
        assert!(
            matches!(error, Error::Config(message) if message == "owned upstream request headers exceeded their bound")
        );
    }
}
