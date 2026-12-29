// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private local PKI and an in-process TLS fixture; no credential text is logged.

use core::net::Ipv4Addr;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::env::temp_dir;
use std::fs;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
use std::process::id;

use tokio::time::Instant;
use tokio::time::sleep;

use super::kme::Server;
use crate::Error;
use crate::Result;

/// Disjoint namespaces for concurrent runtime fixtures within one host process.
static NEXT: AtomicU64 = AtomicU64::new(0);
/// Every local host tool has a finite startup deadline.
const STARTUP: Duration = Duration::from_secs(30);

/// A subprocess always remains owned across failed startup and cancellation.
struct OwnedProcess(Child);

impl OwnedProcess {
    /// Stop and reap a still-running child, preserving operating-system failures.
    fn stop(&mut self) -> Result<()> {
        if self.0.try_wait()?.is_none() {
            self.0.kill()?;
            self.0.wait()?;
        }
        Ok(())
    }
}

impl Drop for OwnedProcess {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            tracing::warn!(%error, "failed to reap owned QKD fixture process");
        }
    }
}

/// The listener and private files belong to one guest.
pub(super) struct Host {
    /// In-process authenticated KME.
    pub(super) server: Server,
    /// Private certificate directory.
    directory: Directory,
}

impl Host {
    /// Generate the per-guest PKI before binding the TLS endpoint.
    pub(super) async fn spawn(address: Ipv4Addr) -> Result<Self> {
        let directory = Directory::create()?;
        directory.pki(address).await?;
        let server = Server::start(&directory.root).await?;
        Ok(Self { server, directory })
    }

    /// Read private PEM contents only for upload to this fixture's owned guest.
    pub(super) fn pem(&self, name: &str) -> Result<String> {
        let path = self.directory.root.join(name);
        fs::read_to_string(&path).map_err(|error| Error::io("read private QKD PEM", path, error))
    }

    /// Retain listener and directory cleanup failures independently.
    pub(super) async fn close(self) -> Result<()> {
        let result = self.server.close().await;
        let cleanup = fs::remove_dir_all(&self.directory.root)
            .map_err(|error| Error::io("remove private QKD directory", &self.directory.root, error));
        crate::owned_calls::finish("local QKD host", result, cleanup)
    }
}

/// Remove partial PKI files on startup failure or audit cancellation.
struct Directory {
    /// Private directory containing the disposable credentials.
    root: PathBuf,
}

impl Directory {
    /// Restrict permissions before issuing any certificates.
    fn create() -> Result<Self> {
        let root = temp_dir().join(format!(
            "mikrotik-qkd-{}-{}",
            id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).map_err(|error| Error::io("create private QKD directory", &root, error))?;
        // No key is generated before the directory becomes private.
        if let Err(error) = fs::set_permissions(&root, Permissions::from_mode(0o700)) {
            let primary = Error::io("protect QKD directory", &root, error);
            let cleanup =
                fs::remove_dir(&root).map_err(|error| Error::io("remove unprotected QKD directory", &root, error));
            return crate::owned_calls::finish("local QKD host", Err(primary), cleanup);
        }
        Ok(Self { root })
    }

    /// Persist only within this fixture's private directory.
    fn write(&self, name: &str, contents: &str) -> Result<()> {
        let path = self.root.join(name);
        fs::write(&path, contents).map_err(|error| Error::io("write QKD runtime file", path, error))
    }

    /// Each external host tool remains owned while its completion is checked.
    async fn openssl(&self, arguments: &[&str]) -> Result<()> {
        let mut process = OwnedProcess(
            Command::new("openssl")
                .current_dir(&self.root)
                .args(arguments)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let deadline = Instant::now() + STARTUP;
        loop {
            if let Some(status) = process.0.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(Error::Tool(format!("OpenSSL QKD PKI command failed: {status}")))
                };
            }
            if Instant::now() >= deadline {
                return Err(Error::Tool("OpenSSL QKD PKI deadline exceeded".into()));
            }
            sleep(Duration::from_millis(20)).await;
        }
    }

    /// Strict host TLS requires CA signing usage as well as leaf authentication usage.
    async fn pki(&self, address: Ipv4Addr) -> Result<()> {
        self.openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            "/CN=audit-owned-qkd-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .await?;
        self.write("server.ext", &format!("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{address},DNS:audit-owned-kme\n"))?;
        self.write(
            "sae.ext",
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n",
        )?;
        for (name, subject) in [("server", "/CN=audit-owned-kme"), ("sae", "/CN=audit-owned-sae")] {
            let key = format!("{name}.key");
            let csr = format!("{name}.csr");
            let pem = format!("{name}.pem");
            let ext = format!("{name}.ext");
            self.openssl(&[
                "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", &key, "-out", &csr, "-subj", subject,
            ])
            .await?;
            self.openssl(&[
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                &pem,
                "-days",
                "2",
                "-extfile",
                &ext,
            ])
            .await?;
        }
        Ok(())
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        if self.root.exists()
            && let Err(error) = fs::remove_dir_all(&self.root)
        {
            tracing::warn!(%error, "failed to remove private QKD runtime directory");
        }
    }
}
