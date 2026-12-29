// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retry budgets and failure classification across crawl modes.

use core::sync::atomic::AtomicUsize;
use core::sync::atomic::Ordering;
use std::io;
use std::io::ErrorKind;

use mikrotik_proto2::Tag;
use mikrotik_proto2::error::LoginError;
use mikrotik_proto2::response::TrapResponse;

use super::*;

struct FailingConnector {
    attempts: AtomicUsize,
    error: fn() -> ClientError,
}

impl SnapshotClientConnector for FailingConnector {
    fn connect<'a>(&'a self, _: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            Err(Error::Client((self.error)()))
        })
    }
}

async fn failed_crawl(error: fn() -> ClientError, retries: usize, attempts: usize) -> TargetFailure {
    let factory = Arc::new(FailingConnector {
        attempts: AtomicUsize::new(0),
        error,
    });
    let report = Crawler::new(factory.clone())
        .with_config(CrawlConfig {
            connect_retries: retries,
            ..CrawlConfig::default()
        })
        .crawl(target("192.0.2.1"))
        .await
        .unwrap();
    assert_eq!(factory.attempts.load(Ordering::Relaxed), attempts);
    assert_eq!(report.failed_targets.len(), 1);
    let encoded = serde_json::to_string(&report.failed_targets[0]).unwrap();
    let saved: CrawlFailure = serde_json::from_str(&encoded).unwrap();
    assert_eq!(saved, report.failed_targets[0]);
    saved.failure
}

#[tokio::test]
async fn one_shot_caps_transient_attempts_and_reports_only_the_last_failure() {
    let reset = || ClientError::Transport {
        command: None,
        source: io::Error::from(ErrorKind::ConnectionReset),
    };
    assert_eq!(failed_crawl(reset, 0, 1).await.kind, FailureKind::ConnectionReset);
    assert_eq!(failed_crawl(reset, 2, 3).await.kind, FailureKind::ConnectionReset);
}

#[tokio::test]
async fn permanent_failures_ignore_the_retry_budget() {
    let login = || {
        ClientError::Login(LoginError::Authentication(TrapResponse {
            tag: Tag::new(),
            category: None,
            message: Some("denied".into()),
        }))
    };
    assert_eq!(failed_crawl(login, 3, 1).await.kind, FailureKind::InvalidCredentials);
    let denied = || ClientError::PermissionDenied {
        command: "/system/resource/print".into(),
        message: "denied".into(),
    };
    let failure = failed_crawl(denied, 3, 1).await;
    assert_eq!(failure.kind, FailureKind::PermissionDenied);
    assert_eq!(failure.command.as_deref(), Some("/system/resource/print"));
    let handshake = || ClientError::Tls(io::Error::other("handshake failed"));
    assert_eq!(failed_crawl(handshake, 3, 1).await.kind, FailureKind::TlsHandshake);
}
