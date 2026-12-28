// SPDX-License-Identifier: MIT OR Apache-2.0

//! Isolate tracing callsite registration from concurrent snapshot tests.

use core::fmt::Debug;
use core::time::Duration;
use std::sync::Arc;
use std::sync::Mutex;

use mikrotik_client::Error;
use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::system::System;
use mikrotik_crawler::SnapshotSource;
use mikrotik_crawler::collect_snapshot_from;
use serde::de::DeserializeOwned;
use tracing::Event;
use tracing::Level;
use tracing::Subscriber;
use tracing::field::Field;
use tracing::subscriber::set_default;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::layer::SubscriberExt as _;

struct OptionalFailures;

impl SnapshotSource for OptionalFailures {
    async fn print<T: DeserializeOwned>(&self, command: PrintCommand) -> Result<Vec<T>, Error> {
        let PrintCommand::System(menu) = command else {
            return Ok(Vec::new());
        };
        let command = command.to_string();
        match menu {
            System::Identity | System::Resource | System::Routerboard => Ok(vec![serde_json::from_str("{}").unwrap()]),
            System::Clock | System::Package => Err(Error::UnsupportedCommand {
                command,
                message: if matches!(menu, System::Clock) {
                    "no such command prefix"
                } else {
                    "no such command or directory (table)"
                }
                .into(),
            }),
            System::PackageUpdate => Err(Error::PermissionDenied {
                command,
                message: "not enough permissions".into(),
            }),
            System::Health => Err(Error::ConnectionClosed { command: Some(command) }),
            _ => Ok(Vec::new()),
        }
    }
}

#[derive(Clone, Default)]
struct EventLevels(Arc<Mutex<Vec<Level>>>);

impl<S: Subscriber> Layer<S> for EventLevels {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        let mut failure = false;
        event.record(&mut |_: &Field, value: &dyn Debug| {
            failure |= format!("{value:?}").contains(" failure: ");
        });
        if failure {
            self.0.lock().unwrap().push(*event.metadata().level());
        }
    }
}

#[tokio::test]
async fn unsupported_optional_commands_are_debug_and_other_failures_remain_warn() {
    let levels = EventLevels::default();
    let _guard = set_default(tracing_subscriber::registry().with(levels.clone()));
    Box::pin(collect_snapshot_from(
        "192.0.2.1:8728",
        &OptionalFailures,
        Duration::from_secs(1),
    ))
    .await
    .unwrap();
    assert_eq!(
        *levels.0.lock().unwrap(),
        [Level::DEBUG, Level::DEBUG, Level::WARN, Level::WARN]
    );
}
