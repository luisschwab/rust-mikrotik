// SPDX-License-Identifier: MIT OR Apache-2.0

//! Queue endpoint rows.
//!
//! This module covers queue configuration and state rows from `/queue/*`.

use alloc::string::String;
use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::FirewallPacketMarkName;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsByteSize;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/queue/tree/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct QueueTree {
    /// Internal `RouterOS` queue ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Queue name.
    pub name: Option<String>,
    /// Parent queue or interface.
    pub parent: Option<String>,
    /// Packet mark selected by this queue.
    pub packet_mark: Option<String>,
    /// Queue discipline name.
    pub queue: Option<String>,
    /// Queue priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u8>,
    /// Configured minimum rate, preserving `RouterOS` unit syntax.
    pub limit_at: Option<String>,
    /// Configured maximum rate, preserving `RouterOS` unit syntax.
    pub max_limit: Option<String>,
    /// Configured burst rate.
    pub burst_limit: Option<String>,
    /// Burst activation threshold.
    pub burst_threshold: Option<String>,
    /// Burst measurement window.
    pub burst_time: Option<String>,
    /// Token bucket size.
    pub bucket_size: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether the queue is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the queue is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Bytes processed by the queue.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Packets processed by the queue.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Packets dropped by the queue.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dropped: Option<u64>,
    /// Current queue rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rate: Option<u64>,
    /// Current packet rate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packet_rate: Option<u64>,
    /// Queued bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub queued_bytes: Option<u64>,
    /// Queued packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub queued_packets: Option<u64>,
}

/// Upload and download whole-number values reported by queue counters and rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueDirectionNumbers {
    /// Upload value.
    pub upload: u64,
    /// Download value.
    pub download: u64,
}

impl FromStr for QueueDirectionNumbers {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (upload, download) = value.split_once('/').ok_or("invalid queue direction pair")?;
        Ok(Self {
            upload: upload.parse().map_err(|_| "invalid queue upload value")?,
            download: download.parse().map_err(|_| "invalid queue download value")?,
        })
    }
}

impl fmt::Display for QueueDirectionNumbers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.upload, self.download)
    }
}

impl Serialize for QueueDirectionNumbers {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for QueueDirectionNumbers {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Response row from `/queue/simple/print`.
///
/// Directional values retain the `RouterOS` upload/download wire pair until a
/// dedicated pair primitive can represent both numbers and special values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SimpleQueue {
    /// Schedule for applying this queue.
    pub time: Option<String>,
    /// Destination prefix or interface selector.
    pub dst: Option<String>,
    /// Comment configured on the queue.
    pub comment: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Queue name.
    pub name: Option<String>,
    /// Target addresses or interfaces.
    pub target: Option<String>,
    /// Parent queue name.
    pub parent: Option<String>,
    /// Packet marks selected by this queue; an empty wire value selects no marks.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub packet_marks: Vec<FirewallPacketMarkName>,
    /// Upload and download queue types.
    pub queue: Option<String>,
    /// Upload and download priorities.
    pub priority: Option<String>,
    /// Upload and download bucket sizes.
    pub bucket_size: Option<String>,
    /// Guaranteed upload and download rates.
    pub limit_at: Option<String>,
    /// Maximum upload and download rates.
    pub max_limit: Option<String>,
    /// Upload and download burst rates.
    pub burst_limit: Option<String>,
    /// Upload and download burst thresholds.
    pub burst_threshold: Option<String>,
    /// Upload and download burst intervals.
    pub burst_time: Option<String>,
    /// Measured upload and download byte rates.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rate: Option<QueueDirectionNumbers>,
    /// Measured upload and download packet rates.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packet_rate: Option<QueueDirectionNumbers>,
    /// Bytes processed in each direction.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<QueueDirectionNumbers>,
    /// Packets processed in each direction.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<QueueDirectionNumbers>,
    /// Queued bytes in each direction.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub queued_bytes: Option<QueueDirectionNumbers>,
    /// Queued packets in each direction.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub queued_packets: Option<QueueDirectionNumbers>,
    /// Packets dropped in each direction.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dropped: Option<QueueDirectionNumbers>,
    /// PCQ substreams in each direction.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub pcq_queues: Option<QueueDirectionNumbers>,
    /// Total measured byte rate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_rate: Option<u64>,
    /// Total measured packet rate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_packet_rate: Option<u64>,
    /// Total bytes processed.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_bytes: Option<u64>,
    /// Total packets processed.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_packets: Option<u64>,
    /// Total queued bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_queued_bytes: Option<u64>,
    /// Total queued packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_queued_packets: Option<u64>,
    /// Total dropped packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_dropped: Option<u64>,
    /// Whether this queue is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether this queue was created dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether `RouterOS` considers this queue invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
}

/// Response row from `/queue/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct QueueInterface {
    /// Advisory text inherited from the referenced interface.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    /// Queue type configured on the interface.
    pub queue: Option<String>,
    /// Queue type currently active on the interface.
    pub active_queue: Option<String>,
    /// Default queue type configured for the interface.
    pub default_queue: Option<String>,
}

/// Response row from `/queue/type/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct QueueType {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this queue type.
    pub name: Option<String>,
    /// Queue implementation kind.
    pub kind: Option<String>,
    /// Classifier used by the PCQ queue.
    pub pcq_classifier: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packet limit for the multi-queue PFIFO queue.
    pub mq_pfifo_limit: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Burst rate configured for the PCQ queue.
    pub pcq_burst_rate: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Burst threshold configured for the PCQ queue.
    pub pcq_burst_threshold: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Burst time configured for the PCQ queue.
    pub pcq_burst_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// IPv4 destination address mask used by PCQ classification.
    pub pcq_dst_address_mask: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// IPv6 destination address mask used by PCQ classification.
    pub pcq_dst_address6_mask: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Per-substream packet limit for the PCQ queue.
    pub pcq_limit: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Rate limit configured for each PCQ substream.
    pub pcq_rate: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// IPv4 source address mask used by PCQ classification.
    pub pcq_src_address_mask: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// IPv6 source address mask used by PCQ classification.
    pub pcq_src_address6_mask: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Total packet limit for the PCQ queue.
    pub pcq_total_limit: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packet limit for the PFIFO queue.
    pub pfifo_limit: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Average packet size used by the RED queue.
    pub red_avg_packet: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Burst allowance used by the RED queue.
    pub red_burst: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packet limit used by the RED queue.
    pub red_limit: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum threshold used by the RED queue.
    pub red_max_threshold: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Minimum threshold used by the RED queue.
    pub red_min_threshold: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packet allotment used by the SFQ queue.
    pub sfq_allot: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Perturb interval used by the SFQ queue.
    pub sfq_perturb: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// IPv6 destination mask values exposed by `RouterOS` for PCQ.
    pub pcq_dst_address6_mask_values: Vec<IpPrefix>,
    /// Whether ECN marking is enabled for FQ-CoDel.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub fq_codel_ecn: Option<bool>,
    /// Number of FQ-CoDel flow queues.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fq_codel_flows: Option<u32>,
    /// FQ-CoDel interval parameter.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fq_codel_interval: Option<RouterOsDuration>,
    /// FQ-CoDel packet limit.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fq_codel_limit: Option<u32>,
    /// FQ-CoDel memory limit.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fq_codel_memlimit: Option<RouterOsByteSize>,
    /// FQ-CoDel deficit-round-robin quantum.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fq_codel_quantum: Option<u32>,
    /// FQ-CoDel target delay.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fq_codel_target: Option<RouterOsDuration>,
}
