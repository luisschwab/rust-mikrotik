// SPDX-License-Identifier: MIT OR Apache-2.0

//! Obtain the Serde wire names declared by an endpoint model without inventing rows.

use std::collections::BTreeSet;

use serde::Deserializer;
use serde::de::DeserializeOwned;
use serde::de::Error as _;
use serde::de::Visitor;
use serde::de::value::Error;

/// Ask the model's deserializer for its root struct fields.
///
/// The visitor deliberately stops before decoding values. Models implemented as
/// maps or other custom shapes may not expose a field list; an empty set makes
/// that limitation visible rather than claiming their fields are known.
pub(super) fn declared_fields<T: DeserializeOwned>() -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    // This synthetic deserializer always returns its sentinel error after
    // recording metadata. The result contains no decoded value to use.
    let _metadata_only = T::deserialize(FieldRecorder(&mut fields));
    fields
}

/// A metadata-only deserializer; no field values are supplied.
struct FieldRecorder<'a>(&'a mut BTreeSet<String>);

impl<'de> Deserializer<'de> for FieldRecorder<'_> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Error> {
        Err(Error::custom("metadata-only deserializer"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Error> {
        self.0.extend(fields.iter().map(|field| (*field).to_owned()));
        Err(Error::custom("metadata-only deserializer"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum
        identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_types::api::interface::EthernetInterface;
    use mikrotik_types::api::interface::EthernetSwitch;
    use mikrotik_types::api::interface::EthernetSwitchPort;
    use mikrotik_types::api::interface::MeshInterface;
    use mikrotik_types::api::interface::PppoeClientInterface;
    use mikrotik_types::api::interface::WireGuardPeer;
    use mikrotik_types::api::ip::DhcpLease;
    use serde::Deserialize;
    use serde::Serialize;

    use super::*;

    #[derive(Deserialize)]
    struct Aliased {
        #[serde(rename = "wire-name", alias = "legacy-name")]
        _field: Option<String>,
    }

    #[test]
    fn ethernet_metadata_includes_grouped_counters_and_matches_serialized_wire_fields() {
        fn assert_fields<T: DeserializeOwned + Serialize + Default>() {
            let wire = serde_json::to_value(T::default()).unwrap();
            let serialized = wire.as_object().unwrap().keys().cloned().collect::<BTreeSet<_>>();
            assert_eq!(declared_fields::<T>(), serialized);
            assert!(serialized.contains("rx-bytes"));
            assert!(serialized.contains("driver-tx-packet"));
        }
        assert_fields::<EthernetInterface>();
        assert_fields::<EthernetSwitch>();
        assert_fields::<EthernetSwitchPort>();
        let fields = declared_fields::<EthernetInterface>();
        for field in ["speed", "full-duplex", "disable-running-check", "cable-settings"] {
            assert!(fields.contains(field));
        }
    }

    #[test]
    fn captures_wire_names_aliases_and_sensitive_input_fields() {
        let fields = declared_fields::<Aliased>();
        assert!(fields.contains("wire-name"));
        assert!(fields.contains("legacy-name"));
        assert!(declared_fields::<DhcpLease>().contains("block-access"));
        assert!(declared_fields::<WireGuardPeer>().contains("private-key"));
        assert!(declared_fields::<MeshInterface>().contains("hwmp-default-hoplimit"));
        assert!(declared_fields::<PppoeClientInterface>().contains("password"));
        assert!(declared_fields::<String>().is_empty());
    }
}
