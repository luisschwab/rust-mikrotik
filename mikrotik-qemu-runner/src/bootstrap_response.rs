// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strictly decode stateful fixture replies without replaying the operation.

use core::any::type_name;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_common::row::BinaryRow;
use mikrotik_common::row::Row;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::OvpnClientInterface;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::interface::VplsInterface;
use mikrotik_types::api::ip::Dns;
use mikrotik_types::api::ip::FirewallRule;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::api::ip::IpProxy;
use mikrotik_types::api::ip::IpsecActivePeer;
use mikrotik_types::api::ip::IpsecInstalledSa;
use mikrotik_types::api::ip::IpsecPskKey;
use mikrotik_types::api::ip::IpsecRsaKey;
use mikrotik_types::api::ip::QkdCachedKey;
use mikrotik_types::api::ip::QkdKeysReply;
use mikrotik_types::api::ip::QkdStatus;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::service::CertificateImportResult;
use mikrotik_types::api::service::CertificateRequestProgress;
use mikrotik_types::api::service::CertificateScepOtpGenerated;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::DiskFormatProgress;
use mikrotik_types::api::service::DiskScanResponse;
use mikrotik_types::api::service::DiskTestProgress;
use mikrotik_types::api::service::DiskTraffic;
use mikrotik_types::api::service::File;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::Note;
use mikrotik_types::api::tool::BandwidthServer;
use mikrotik_types::api::tool::BandwidthTestProgress;
use mikrotik_types::api::tool::FetchProgress;
use mikrotik_types::api::tool::FloodPingStatistics;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::api::tool::PingSpeedStatistics;
use mikrotik_types::api::tool::TracerouteHop;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use serde::de::DeserializeOwned;

use crate::Error;
use crate::Result;

/// Field-name evidence from a strictly decoded finite bootstrap response.
///
/// This metadata contains no response values, including generated credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapResponseAudit {
    /// Exact finite bootstrap command.
    command: String,
    /// Response type whose strict decoder accepted these rows.
    model: &'static str,
    /// Wire field names, with every field value discarded.
    observed_fields: BTreeSet<String>,
}

impl BootstrapResponseAudit {
    /// Command that produced the validated response rows.
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Fully qualified response-model name used for strict decoding.
    #[must_use]
    pub const fn model(&self) -> &'static str {
        self.model
    }

    /// Union of field names present in the actual response rows.
    #[must_use]
    pub const fn observed_fields(&self) -> &BTreeSet<String> {
        &self.observed_fields
    }
}

/// Retain field-only metadata after a dedicated fixture has strictly decoded its rows.
pub(crate) fn capture<T: DeserializeOwned>(command: &str, rows: &[Row]) -> Result<Option<BootstrapResponseAudit>> {
    Client::decode_rows::<T>(command, rows)?;
    Ok((!rows.is_empty()).then(|| BootstrapResponseAudit {
        command: command.to_owned(),
        model: type_name::<T>(),
        observed_fields: rows.iter().flat_map(|row| row.keys().cloned()).collect(),
    }))
}

/// Strict binary file decoding records fields without converting contents into strings.
pub(super) fn capture_binary_files(rows: &[BinaryRow]) -> Result<Option<BootstrapResponseAudit>> {
    Client::decode_binary_rows::<File>("/file/print", rows)?;
    Ok((!rows.is_empty()).then(|| BootstrapResponseAudit {
        command: "/file/print".into(),
        model: type_name::<File>(),
        observed_fields: rows
            .iter()
            .flat_map(|row| row.attributes().map(|(field, _)| field.to_owned()))
            .collect(),
    }))
}

/// Validate the private serialized envelope while real key material is still in memory.
fn capture_qkd_keys(command: &str, rows: &[Row]) -> Result<Option<BootstrapResponseAudit>> {
    let replies = Client::decode_rows::<QkdKeysReply>(command, rows)?;
    for reply in replies {
        let batch = reply.keys.ok_or_else(|| Error::Assertion {
            router: "QKD response".into(),
            command: command.into(),
            message: "QKD key response has no batch".into(),
        })?;
        batch.decode_keys().map_err(|error| Error::Assertion {
            router: "QKD response".into(),
            command: command.into(),
            message: error.to_string(),
        })?;
    }
    capture::<QkdKeysReply>(command, rows)
}

/// Validate the actual reply while it is available, before values are discarded.
/// Replaying these operations could generate new credentials or consume a file;
/// print collection cannot validate their non-print response models instead.
pub(super) fn validate(command: &str, rows: &[Row]) -> Result<Option<BootstrapResponseAudit>> {
    match command {
        "/ip/ipsec/active-peers/print" => capture::<IpsecActivePeer>(command, rows),
        "/ip/ipsec/installed-sa/print" => capture::<IpsecInstalledSa>(command, rows),
        "/disk/scan" => capture::<DiskScanResponse>(command, rows),
        "/disk/test" => capture::<DiskTestProgress>(command, rows),
        "/disk/monitor-traffic" => capture::<DiskTraffic>(command, rows),
        "/interface/bridge/print" => capture::<Bridge>(command, rows),
        "/ip/firewall/filter/print"
        | "/ip/firewall/mangle/print"
        | "/ip/firewall/nat/print"
        | "/ip/firewall/raw/print" => capture::<FirewallRule>(command, rows),
        "/tool/traffic-generator/raw-packet-template/print" => capture::<TrafficRawPacketTemplate>(command, rows),
        "/file/print" => capture::<File>(command, rows),
        "/disk/print" => capture::<Disk>(command, rows),
        "/disk/format" | "/disk/format-drive" => capture::<DiskFormatProgress>(command, rows),
        "/tool/traffic-generator/packet-template/print" => capture::<TrafficPacketTemplate>(command, rows),
        "/routing/isis/interface-template/print" => capture::<RoutingIsisInterfaceTemplate>(command, rows),
        "/interface/ovpn-client/print" => capture::<OvpnClientInterface>(command, rows),
        "/interface/pppoe-client/print" => capture::<PppoeClientInterface>(command, rows),
        "/interface/vpls/print" => capture::<VplsInterface>(command, rows),
        "/system/identity/print" => capture::<Identity>(command, rows),
        "/system/note/print" => capture::<Note>(command, rows),
        "/ip/dns/print" => capture::<Dns>(command, rows),
        "/ip/proxy/print" => capture::<IpProxy>(command, rows),
        "/ip/ipsec/key/rsa/print" | "/ip/ipsec/key/print" => capture::<IpsecRsaKey>(command, rows),
        "/ip/ipsec/key/qkd/get-key" | "/ip/ipsec/key/qkd/get-key-with-ids" => capture_qkd_keys(command, rows),
        "/ip/ipsec/key/qkd/get-status" => capture::<QkdStatus>(command, rows),
        "/ip/ipsec/key/qkd/get-key-cached" => capture::<QkdCachedKey>(command, rows),
        "/ip/ipsec/key/qkd/print" => capture::<IpIpsecKeyQkd>(command, rows),
        "/ip/ipsec/key/psk/print" => capture::<IpsecPskKey>(command, rows),
        "/certificate/import" => capture::<CertificateImportResult>(command, rows),
        "/certificate/create-certificate-request" => capture::<CertificateRequestProgress>(command, rows),
        "/certificate/scep-server/otp/generate" => capture::<CertificateScepOtpGenerated>(command, rows),
        "/ping" | "/tool/ping" => capture::<PingResult>(command, rows),
        "/tool/bandwidth-server/print" => capture::<BandwidthServer>(command, rows),
        "/tool/bandwidth-test" => capture::<BandwidthTestProgress>(command, rows),
        "/tool/ping-speed" => capture::<PingSpeedStatistics>(command, rows),
        "/tool/flood-ping" => capture::<FloodPingStatistics>(command, rows),
        "/tool/traceroute" => capture::<TracerouteHop>(command, rows),
        "/tool/fetch" => capture::<FetchProgress>(command, rows),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use core::slice;

    use mikrotik_client::Error as ClientError;

    use super::*;

    #[test]
    fn storage_progress_is_strictly_decoded_and_retains_only_field_names() {
        for (command, row) in [
            (
                "/disk/format",
                Row::from([
                    (".section".into(), "2".into()),
                    ("output".into(), "sata1: format done".into()),
                ]),
            ),
            (
                "/disk/format-drive",
                Row::from([(".section".into(), "1".into()), ("formatted".into(), "100".into())]),
            ),
        ] {
            let audit = validate(command, slice::from_ref(&row)).unwrap().unwrap();
            assert_eq!(audit.model(), type_name::<DiskFormatProgress>());
            assert_eq!(audit.observed_fields(), &row.keys().cloned().collect());
            assert!(!format!("{audit:?}").contains("sata1: format done"));
            let mut unknown = row;
            unknown.insert("future-storage-field".into(), "1".into());
            assert!(validate(command, &[unknown]).is_err());
        }
    }

    #[test]
    fn qkd_bootstrap_checks_inner_batch_before_retaining_only_field_names() {
        let material = "A5".repeat(32);
        let row = Row::from([(
            "keys".into(),
            format!("00000000-0000-4000-8000-000000000001: {material}"),
        )]);
        for operation in ["get-key", "get-key-with-ids"] {
            let command = format!("/ip/ipsec/key/qkd/{operation}");
            let audit = validate(&command, slice::from_ref(&row)).unwrap().unwrap();
            assert_eq!(audit.observed_fields, BTreeSet::from(["keys".into()]));
            assert!(!format!("{audit:?}").contains(&material));
            let malformed = Row::from([("keys".into(), "owned-private-malformed-payload".into())]);
            let error = validate(&command, &[malformed]).unwrap_err();
            assert!(!format!("{error:?}").contains("owned-private-malformed-payload"));
            assert!(!error.to_string().contains("owned-private-malformed-payload"));
        }
    }
    use crate::Error;

    #[test]
    fn native_stored_keys_decode_strictly_and_record_only_field_metadata() {
        let captures: serde_json::Value = serde_json::from_str(include_str!(
            "../../mikrotik-types/tests/fixtures/chr-ipsec-stored-keys.json"
        ))
        .unwrap();
        for capture in captures.as_array().unwrap() {
            let command = capture["command"].as_str().unwrap();
            let mut rows: Vec<Row> = serde_json::from_value(capture["rows"].clone()).unwrap();
            let evidence = validate(command, &rows).unwrap().unwrap();
            assert_eq!(evidence.command(), command);
            assert_eq!(evidence.observed_fields().len(), rows[0].len());
            assert!(!format!("{evidence:?}").contains("audit-native-rsa"));
            rows[0].insert("unmodeled-private-key-field".into(), "private-fixture".into());
            let error = validate(command, &rows).unwrap_err();
            assert!(!error.to_string().contains("private-fixture"));
        }
    }

    #[test]
    fn binary_file_metadata_decodes_contents_without_discarding_fields_or_leaking_values() {
        let row = BinaryRow::from_attributes([
            (".id".into(), Some(b"*1".to_vec())),
            ("name".into(), Some(b"owned.backup".to_vec())),
            ("size".into(), Some(b"7".to_vec())),
            ("contents".into(), Some(vec![0, 255, 254, 65, 10, 255, 90])),
        ]);
        let audit = capture_binary_files(slice::from_ref(&row)).unwrap().unwrap();
        assert!(audit.observed_fields().contains("contents"));
        assert_eq!(audit.model(), type_name::<File>());
        let files = Client::decode_binary_rows::<File>("/file/print", &[row]).unwrap();
        assert_eq!(
            files[0].contents.as_ref().unwrap().expose_secret(),
            &[0, 255, 254, 65, 10, 255, 90]
        );
        let invalid = BinaryRow::from_attributes([("size".into(), Some(b"private-invalid-size".to_vec()))]);
        let error = capture_binary_files(&[invalid]).unwrap_err();
        assert!(!error.to_string().contains("private-invalid-size"));
    }

    #[test]
    fn interface_reset_readbacks_reject_unmodeled_fields() {
        for command in [
            "/interface/ovpn-client/print",
            "/interface/pppoe-client/print",
            "/interface/vpls/print",
        ] {
            let mut row = Row::from([
                ("name".to_owned(), "audit-reset-interface".to_owned()),
                ("disabled".to_owned(), "true".to_owned()),
                ("comment".to_owned(), "audit-reset-changed".to_owned()),
            ]);
            assert!(validate(command, slice::from_ref(&row)).unwrap().is_some());
            row.insert("new-reset-field".to_owned(), "true".to_owned());
            assert!(matches!(
                validate(command, &[row]),
                Err(Error::Client(ClientError::Decode(_)))
            ));
        }
    }

    #[test]
    fn packet_header_readbacks_are_strict_before_values_are_discarded() {
        let command = "/tool/traffic-generator/packet-template/print";
        let mut row = Row::from([
            ("udp-src-port".to_owned(), "5000-5003".to_owned()),
            ("ip-src".to_owned(), "192.0.2.1,198.51.100.1".to_owned()),
            ("assumed-mac-dst".to_owned(), "02:52:00:01:00:02".to_owned()),
        ]);
        assert!(validate(command, slice::from_ref(&row)).unwrap().is_some());
        row.insert("new-template-field".to_owned(), "true".to_owned());
        assert!(matches!(
            validate(command, &[row]),
            Err(Error::Client(ClientError::Decode(_)))
        ));
        let invalid = Row::from([("udp-src-port".to_owned(), "5003-5000".to_owned())]);
        assert!(matches!(
            validate(command, &[invalid]),
            Err(Error::Client(ClientError::Decode(_)))
        ));
    }

    #[test]
    fn generated_packet_readbacks_reject_unmodeled_fields_and_invalid_ranges() {
        let command = "/tool/traffic-generator/raw-packet-template/print";
        let mut row = Row::from([
            ("random-ranges".to_owned(), "54:16:5000-5003".to_owned()),
            ("ip-header-offset".to_owned(), "14,34".to_owned()),
            ("udp-compute-checksum".to_owned(), "false".to_owned()),
        ]);
        assert!(validate(command, slice::from_ref(&row)).unwrap().is_some());
        row.insert("new-generated-field".to_owned(), "true".to_owned());
        assert!(matches!(
            validate(command, &[row]),
            Err(Error::Client(ClientError::Decode(_)))
        ));
        let invalid = Row::from([("random-ranges".to_owned(), "54:16:0-65536".to_owned())]);
        assert!(matches!(
            validate(command, &[invalid]),
            Err(Error::Client(ClientError::Decode(_)))
        ));
    }

    #[test]
    fn script_output_is_decoded_before_cleanup_and_never_leaked_in_failures() {
        let command = "/file/print";
        let mut row = Row::from([
            ("name".to_owned(), "audit-root-execute.txt".to_owned()),
            ("contents".to_owned(), "private-script-output".to_owned()),
            ("size".to_owned(), "21".to_owned()),
        ]);
        let audit = validate(command, slice::from_ref(&row)).unwrap().unwrap();
        assert!(audit.observed_fields().contains("contents"));
        assert!(!format!("{audit:?}").contains("private-script-output"));
        row.insert("new-file-field".to_owned(), "true".to_owned());
        let error = validate(command, &[row]).unwrap_err();
        assert!(!format!("{error:?}").contains("private-script-output"));
        assert!(!error.to_string().contains("private-script-output"));
        assert!(matches!(error, Error::Client(ClientError::Decode(_))));
    }

    #[test]
    fn singleton_states_are_decoded_before_restoration() {
        for (command, field, value) in [
            ("/system/identity/print", "name", "CHR"),
            ("/system/note/print", "show-at-login", "true"),
            ("/ip/dns/print", "max-concurrent-queries", "100"),
            ("/ip/proxy/print", "max-client-connections", "600"),
        ] {
            let row = Row::from([(field.to_owned(), value.to_owned())]);
            let audit = validate(command, slice::from_ref(&row)).unwrap().unwrap();
            assert_eq!(audit.command(), command);
            assert_eq!(audit.observed_fields(), &BTreeSet::from([field.to_owned()]));
            let mut unknown = row;
            unknown.insert("future-reset-field".to_owned(), "true".to_owned());
            assert!(matches!(
                validate(command, &[unknown]),
                Err(Error::Client(ClientError::Decode(_)))
            ));
        }
        assert!(matches!(
            validate(
                "/ip/dns/print",
                &[Row::from([("max-concurrent-queries".to_owned(), "-1".to_owned())])]
            ),
            Err(Error::Client(ClientError::Decode(_)))
        ));
    }

    #[test]
    fn stateful_replies_reject_unknown_fields_without_exposing_generated_passwords() {
        let command = "/certificate/scep-server/otp/generate";
        let row = Row::from([
            ("password".to_owned(), "generated-fixture-secret".to_owned()),
            ("new-field".to_owned(), "true".to_owned()),
        ]);
        let error = validate(command, &[row]).unwrap_err();
        assert!(!format!("{error:?}").contains("generated-fixture-secret"));
        assert!(!error.to_string().contains("generated-fixture-secret"));
        let Error::Client(ClientError::Decode(error)) = error else {
            panic!("expected structured decoding failure");
        };
        assert_eq!(error.command(), command);
        assert!(error.model().ends_with("CertificateScepOtpGenerated"));
        assert!(error.message().contains("new-field"));
    }

    #[test]
    fn diagnostics_decode_timeouts_and_redact_private_http_payloads() {
        validate(
            "/ping",
            &[Row::from([
                ("host".to_owned(), "198.18.254.2".to_owned()),
                ("packet-loss".to_owned(), "100".to_owned()),
                ("status".to_owned(), "timeout".to_owned()),
            ])],
        )
        .unwrap();
        validate(
            "/tool/traceroute",
            &[Row::from([
                ("last".to_owned(), "timeout".to_owned()),
                ("error".to_owned(), "Too many hops".to_owned()),
            ])],
        )
        .unwrap();
        let error = validate(
            "/tool/fetch",
            &[Row::from([
                ("data".to_owned(), "private-response-body".to_owned()),
                ("http-headers".to_owned(), "private-cookie-token".to_owned()),
                ("new-field".to_owned(), "true".to_owned()),
            ])],
        )
        .unwrap_err();
        assert!(!format!("{error:?}").contains("private-response-body"));
        assert!(!format!("{error:?}").contains("private-cookie-token"));
        assert!(matches!(error, Error::Client(ClientError::Decode(_))));
    }

    #[test]
    fn captured_shape_retains_field_names_and_discards_generated_values() {
        let audit = validate(
            "/certificate/scep-server/otp/generate",
            &[Row::from([(
                "password".to_owned(),
                "generated-fixture-secret".to_owned(),
            )])],
        )
        .unwrap()
        .unwrap();
        assert_eq!(audit.command(), "/certificate/scep-server/otp/generate");
        assert!(audit.model().ends_with("CertificateScepOtpGenerated"));
        assert_eq!(audit.observed_fields(), &BTreeSet::from(["password".to_owned()]));
        assert!(!format!("{audit:?}").contains("generated-fixture-secret"));
        assert!(validate("/certificate/import", &[]).unwrap().is_none());
    }

    #[test]
    fn import_counts_and_csr_progress_are_checked_before_reply_disposal() {
        for (command, row) in [
            (
                "/certificate/import",
                Row::from([("certificates-imported".to_owned(), "-1".to_owned())]),
            ),
            (
                "/certificate/create-certificate-request",
                Row::from([(".section".to_owned(), "-1".to_owned())]),
            ),
        ] {
            assert!(matches!(
                validate(command, &[row]),
                Err(Error::Client(ClientError::Decode(_)))
            ));
        }
        validate(
            "/certificate/import",
            &[Row::from([("certificates-imported".to_owned(), "1".to_owned())])],
        )
        .unwrap();
        validate(
            "/certificate/create-certificate-request",
            &[Row::from([
                (".section".to_owned(), "0".to_owned()),
                ("progress".to_owned(), "done".to_owned()),
            ])],
        )
        .unwrap();
    }
}
