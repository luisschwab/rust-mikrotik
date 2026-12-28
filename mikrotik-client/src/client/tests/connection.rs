// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn connect_backoff_doubles_until_cap() {
    assert_eq!(
        next_connect_delay(CONNECT_RETRY_INITIAL_DELAY, CONNECT_RETRY_MAX_DELAY),
        Duration::from_millis(500)
    );
    assert_eq!(
        next_connect_delay(Duration::from_secs(4), CONNECT_RETRY_MAX_DELAY),
        CONNECT_RETRY_MAX_DELAY
    );
    assert_eq!(
        next_connect_delay(CONNECT_RETRY_MAX_DELAY, CONNECT_RETRY_MAX_DELAY),
        CONNECT_RETRY_MAX_DELAY
    );
    assert_eq!(
        next_connect_delay(Duration::from_secs(4), Duration::from_secs(1)),
        Duration::from_secs(1)
    );
}

#[test]
fn connect_backoff_retries_only_transient_errors() {
    assert!(is_transient_connect_error(&Error::Transport {
        command: None,
        source: IoError::from(ErrorKind::ConnectionRefused),
    }));
    assert!(is_transient_connect_error(&Error::Timeout {
        operation: "test connection",
        duration: Duration::from_secs(1),
    }));
    assert!(is_transient_connect_error(&Error::ConnectionClosed { command: None }));
    assert!(!is_transient_connect_error(&Error::Transport {
        command: None,
        source: IoError::from(ErrorKind::PermissionDenied),
    }));
    assert!(!is_transient_connect_error(&Error::Trap {
        command: "/test/print".to_owned(),
        category: None,
        message: "bad command".to_owned(),
    }));
}

#[tokio::test]
async fn expired_attempts_and_refused_connections_exercise_retry_deadlines() {
    let expired = connect_attempt(&config(), Duration::ZERO).await;
    assert!(matches!(
        expired,
        Err(Error::Timeout {
            duration: Duration::ZERO,
            ..
        })
    ));
    let no_budget = config().with_connect_retry_timeout(Duration::ZERO);
    assert!(matches!(
        Client::connect(no_budget).await,
        Err(Error::Timeout {
            duration: Duration::ZERO,
            ..
        })
    ));

    for label in [None, Some("R01")] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let mut retry = ClientBuilder::new(
            "127.0.0.1",
            Protocol::Api,
            Credentials {
                username: "admin".to_owned(),
                password: None,
            },
        )
        .with_port(port)
        .with_connect_retry_timeout(Duration::from_millis(8))
        .with_connect_attempt_timeout(Duration::from_millis(2))
        .with_connect_retry_max_delay(Duration::from_millis(1));
        if let Some(label) = label {
            retry = retry.with_log_label(label);
        }
        assert!(matches!(Client::connect(retry).await, Err(Error::Transport { .. })));
    }
}
