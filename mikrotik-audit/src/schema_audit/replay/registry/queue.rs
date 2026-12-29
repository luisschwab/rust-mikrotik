// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete queue response models for offline native replay.

use mikrotik_types::api::queue::QueueInterface;
use mikrotik_types::api::queue::QueueTree;
use mikrotik_types::api::queue::QueueType;
use mikrotik_types::api::queue::SimpleQueue;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<QueueTree>("/queue/tree/print", "queue.queue-tree"),
        entry::<SimpleQueue>("/queue/simple/print", "queue.simple-queue"),
        entry::<QueueInterface>("/queue/interface/print", "queue.queue-interface"),
        entry::<QueueType>("/queue/type/print", "queue.queue-type"),
    ]
}
