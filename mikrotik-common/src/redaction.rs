// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sensitive-value redaction helpers.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::row::Row;

/// Return a copy of a raw row with sensitive values replaced.
#[must_use]
pub fn redact_row(row: &Row) -> Row {
    row.iter()
        .map(|(key, value)| {
            let value = if is_sensitive_key(key) {
                "<redacted>".to_owned()
            } else {
                value.clone()
            };
            (key.clone(), value)
        })
        .collect::<BTreeMap<_, _>>()
}

/// Return a redacted raw row using command-specific secret-field knowledge.
#[must_use]
pub fn redact_command_row(command: &str, row: &Row) -> Row {
    let mut redacted = redact_row(row);
    // These endpoint-local properties describe policy rather than credential material.
    let policy_fields: &[&str] = match command {
        "/user/settings/print" => &["minimum-password-length"],
        "/ip/ssh/print" => &["always-allow-password-login", "password-authentication"],
        _ => &[],
    };
    for field in policy_fields {
        if let Some(value) = row.get(*field) {
            redacted.insert((*field).to_owned(), value.clone());
        }
    }
    // RSA metadata exposes only a presence flag, never the private material itself.
    if matches!(command, "/ip/ipsec/key/rsa/print" | "/ip/ipsec/key/print")
        && let Some(value) = row
            .get("private-key")
            .filter(|value| matches!(value.as_str(), "true" | "false"))
    {
        redacted.insert("private-key".into(), value.clone());
    }
    // Bonding's aggregation key is a numeric LACP identifier, not credential material.
    if command == "/interface/bonding/monitor-slaves"
        && let Some(value) = row.get("key").filter(|value| value.parse::<u16>().is_ok())
    {
        redacted.insert("key".into(), value.clone());
    }
    let field = match command {
        "/snmp/community/print" => Some("name"),
        "/file/read" => Some("data"),
        "/file/print" => Some("contents"),
        "/interface/wireless/security-profiles/print" => Some("mschapv2-username"),
        "/system/upgrade/mirror/print" => Some("user"),
        "/system/script/environment/print" => Some("value"),
        "/system/script/print" => Some("source"),
        "/system/scheduler/print" | "/tool/traffic-monitor/print" => Some("on-event"),
        "/system/script/get"
        | "/system/scheduler/get"
        | "/tool/traffic-monitor/get"
        | "/ip/dhcp-server/get"
        | "/ip/ipsec/key/psk/get"
        | "/ip/ipsec/key/qkd/get-key"
        | "/ip/ipsec/key/qkd/get-key-cached"
        | "/ip/ipsec/key/qkd/get-key-with-ids"
        | "/system/keymat-provider/qkd-get-key"
        | "/system/keymat-provider/qkd-get-key-with-ids" => Some("ret"),
        "/system/script/environment/get" | "/system/history/get" | "/interface/vrrp/get" => Some("ret"),
        "/tool/sniffer/packet/print" | "/tool/sniffer/quick" => Some("data"),
        "/tool/sniffer/packet/get" => Some("ret"),
        "/file/get" | "/certificate/scep-server/otp/generate" | "/certificate/scep-server/otp/get" => Some("ret"),
        _ => None,
    };
    if let Some(field) = field
        && let Some(value) = redacted.get_mut(field)
    {
        "<redacted>".clone_into(value);
    }
    if command == "/tool/fetch" {
        for field in ["data", "http-headers"] {
            if let Some(value) = redacted.get_mut(field) {
                "<redacted>".clone_into(value);
            }
        }
    }
    if matches!(
        command,
        "/ip/ipsec/key/qkd/get-key"
            | "/ip/ipsec/key/qkd/get-key-cached"
            | "/ip/ipsec/key/qkd/get-key-with-ids"
            | "/system/keymat-provider/qkd-get-key"
            | "/system/keymat-provider/qkd-get-key-with-ids"
    ) {
        // Bulk key retrieval embeds credential material in the plural envelope.
        if let Some(value) = redacted.get_mut("keys") {
            "<redacted>".clone_into(value);
        }
    }
    if command == "/system/history/print" {
        for field in ["undo", "redo"] {
            if let Some(value) = redacted.get_mut(field) {
                "<redacted>".clone_into(value);
            }
        }
    }
    redacted
}

/// Return whether a `RouterOS` row key likely carries sensitive material.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let key = key
        .bytes()
        .filter_map(|byte| {
            if byte.is_ascii_alphanumeric() {
                Some(byte.to_ascii_lowercase())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();

    key == b"key"
        || key == b"enckey"
        || key == b"leasescript"
        || key == b"onbackup"
        || key == b"onmaster"
        || key == b"onfail"
        || key == b"modeminit"
        || key == b"pin"
        || key == b"simpin"
        || key == b"cak"
        || key == b"ckn"
        || key == b"keyval"
        || key == b"reconfigurekey"
        || key == b"tcpmd5key"
        || key == b"managementprotectionkey"
        || matches!(
            key.as_slice(),
            b"statickey0" | b"statickey1" | b"statickey2" | b"statickey3"
        )
        || contains_ascii(&key, b"password")
        || contains_ascii(&key, b"passphrase")
        || contains_ascii(&key, b"secret")
        || contains_ascii(&key, b"privatekey")
        || contains_ascii(&key, b"presharedkey")
        || contains_ascii(&key, b"authkey")
        || contains_ascii(&key, b"community")
}

/// Return whether `needle` appears in `haystack`.
#[must_use]
fn contains_ascii(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|candidate| candidate == needle)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::string::ToString as _;

    use super::*;

    #[test]
    fn provider_delivery_envelopes_are_private_without_hiding_status_sizes() {
        let row = Row::from([
            ("keys".into(), "private-key-batch".into()),
            ("ret".into(), "private-scalar".into()),
            ("key-size".into(), "256".into()),
        ]);
        for command in [
            "/system/keymat-provider/qkd-get-key",
            "/system/keymat-provider/qkd-get-key-with-ids",
        ] {
            let redacted = redact_command_row(command, &row);
            assert_eq!(redacted["keys"], "<redacted>");
            assert_eq!(redacted["ret"], "<redacted>");
            assert_eq!(redacted["key-size"], "256");
        }
        assert_eq!(
            redact_command_row("/system/keymat-provider/qkd-get-status", &row)["key-size"],
            "256"
        );
    }

    #[test]
    fn installed_sa_keys_are_redacted_without_hiding_public_key_size() {
        let row = Row::from([
            ("auth-key".into(), "private-auth-material".into()),
            ("enc-key".into(), "private-encryption-material".into()),
            ("enc-key-size".into(), "128".into()),
        ]);
        let redacted = redact_command_row("/ip/ipsec/installed-sa/print", &row);
        assert_eq!(redacted["auth-key"], "<redacted>");
        assert_eq!(redacted["enc-key"], "<redacted>");
        assert_eq!(redacted["enc-key-size"], "128");
    }

    #[test]
    fn qkd_key_payloads_are_private_even_when_returned_as_a_scalar() {
        let row = Row::from([
            ("ret".into(), "owned-private-key-payload".into()),
            ("key".into(), "owned-private-key-payload".into()),
            ("keys".into(), "owned-private-key-envelope".into()),
            ("key-size".into(), "256".into()),
        ]);
        for operation in ["get-key", "get-key-cached", "get-key-with-ids"] {
            let redacted = redact_command_row(&alloc::format!("/ip/ipsec/key/qkd/{operation}"), &row);
            assert_eq!(redacted["ret"], "<redacted>");
            assert_eq!(redacted["key"], "<redacted>");
            assert_eq!(redacted["keys"], "<redacted>");
            assert_eq!(redacted["key-size"], "256");
        }
        assert_eq!(
            redact_command_row("/ip/ipsec/key/qkd/get-status", &row)["ret"],
            row["ret"]
        );
    }

    #[test]
    fn rsa_private_key_presence_preserves_only_boolean_metadata() {
        for flag in ["true", "false"] {
            let row = Row::from([
                ("private-key".into(), flag.into()),
                ("key".into(), "private-fixture".into()),
                ("password".into(), "private-fixture".into()),
            ]);
            let redacted = redact_command_row("/ip/ipsec/key/rsa/print", &row);
            assert_eq!(redacted["private-key"], flag);
            assert_eq!(redacted["key"], "<redacted>");
            assert_eq!(redacted["password"], "<redacted>");
            assert_eq!(
                redact_command_row("/unrelated/print", &row)["private-key"],
                "<redacted>"
            );
        }
        for value in ["private-fixture", "TRUE", "yes", ""] {
            let row = Row::from([("private-key".into(), value.into())]);
            assert_eq!(
                redact_command_row("/ip/ipsec/key/rsa/print", &row)["private-key"],
                "<redacted>"
            );
        }
        let scalar = Row::from([("ret".into(), "private-fixture".into())]);
        assert_eq!(
            redact_command_row("/ip/ipsec/key/psk/get", &scalar)["ret"],
            "<redacted>"
        );
        assert_eq!(redact_command_row("/ip/ipsec/key/rsa/get", &scalar), scalar);
    }

    #[test]
    fn lacp_aggregation_keys_preserve_only_native_numeric_identifiers() {
        let row = Row::from([
            ("key".into(), "0".into()),
            ("password".into(), "private-fixture".into()),
        ]);
        let monitor = redact_command_row("/interface/bonding/monitor-slaves", &row);
        assert_eq!(monitor["key"], "0");
        assert_eq!(monitor["password"], "<redacted>");
        assert_eq!(redact_command_row("/unrelated/print", &row)["key"], "<redacted>");
        let secret = Row::from([("key".into(), "private-fixture".into())]);
        assert_eq!(
            redact_command_row("/interface/bonding/monitor-slaves", &secret)["key"],
            "<redacted>"
        );
    }

    #[test]
    fn password_policy_metadata_is_retained_only_on_its_endpoint() {
        let row = Row::from([
            ("minimum-password-length".into(), "12".into()),
            ("always-allow-password-login".into(), "true".into()),
            ("password-authentication".into(), "yes-if-no-key".into()),
            ("password".into(), "private-fixture".into()),
        ]);
        assert_eq!(
            redact_command_row("/user/settings/print", &row)["minimum-password-length"],
            "12"
        );
        let ssh = redact_command_row("/ip/ssh/print", &row);
        assert_eq!(ssh["always-allow-password-login"], "true");
        assert_eq!(ssh["password-authentication"], "yes-if-no-key");
        assert_eq!(ssh["password"], "<redacted>");
        assert_eq!(redact_row(&row)["password-authentication"], "<redacted>");
    }

    #[test]
    fn legacy_wireless_keys_and_login_identities_are_redacted() {
        let row: Row = [
            "management-protection-key",
            "static-key-0",
            "static-key-1",
            "static-key-2",
            "static-key-3",
            "static-sta-private-key",
            "mschapv2-password",
            "mschapv2-username",
        ]
        .into_iter()
        .map(|field| (field.into(), "private-fixture".into()))
        .collect();
        let redacted = redact_command_row("/interface/wireless/security-profiles/print", &row);
        assert!(redacted.values().all(|value| value == "<redacted>"));
        let mirror = Row::from([("user".into(), "private-fixture".into())]);
        assert_eq!(
            redact_command_row("/system/upgrade/mirror/print", &mirror)["user"],
            "<redacted>"
        );
        assert_eq!(
            redact_row(&Row::from([("hkdf-secret".into(), "private-fixture".into())]))["hkdf-secret"],
            "<redacted>"
        );
    }

    #[test]
    fn dhcp_lease_programs_are_private_in_raw_rows_and_scalar_diagnostics() {
        let row = Row::from([
            ("name".into(), "owned-server".into()),
            ("lease-script".into(), "private-program-fixture".into()),
        ]);
        let redacted = redact_command_row("/ip/dhcp-server/print", &row);
        assert_eq!(redacted["lease-script"], "<redacted>");
        assert_eq!(redacted["name"], "owned-server");
        let scalar = Row::from([("ret".into(), "private-program-fixture".into())]);
        assert_eq!(redact_command_row("/ip/dhcp-server/get", &scalar)["ret"], "<redacted>");
    }

    #[test]
    fn embedded_program_credentials_are_private_in_command_decode_diagnostics() {
        let row = Row::from([
            ("name".into(), "audit-code".into()),
            ("source".into(), "private-program".into()),
            ("on-event".into(), "private-event".into()),
            ("ret".into(), "private-scalar".into()),
        ]);
        assert_eq!(redact_command_row("/system/script/print", &row)["source"], "<redacted>");
        for command in ["/system/scheduler/print", "/tool/traffic-monitor/print"] {
            assert_eq!(redact_command_row(command, &row)["on-event"], "<redacted>");
        }
        for command in [
            "/system/script/get",
            "/system/scheduler/get",
            "/tool/traffic-monitor/get",
        ] {
            let redacted = redact_command_row(command, &row);
            assert_eq!(redacted["ret"], "<redacted>");
            assert_eq!(redacted["name"], "audit-code");
        }
        assert_eq!(redact_command_row("/unrelated/print", &row), row);
    }

    #[test]
    fn script_values_and_history_commands_are_private_in_raw_decode_diagnostics() {
        let row = Row::from([
            ("value".into(), "private-variable".into()),
            ("ret".into(), "private-scalar".into()),
            ("undo".into(), "private-undo-command".into()),
            ("redo".into(), "private-redo-command".into()),
            ("action".into(), "device added".into()),
        ]);
        let environment = redact_command_row("/system/script/environment/print", &row);
        assert_eq!(environment["value"], "<redacted>");
        for command in ["/system/script/environment/get", "/system/history/get"] {
            assert_eq!(redact_command_row(command, &row)["ret"], "<redacted>");
        }
        let history = redact_command_row("/system/history/print", &row);
        assert_eq!(history["undo"], "<redacted>");
        assert_eq!(history["redo"], "<redacted>");
        assert_eq!(history["action"], "device added");
        assert_eq!(redact_command_row("/unrelated/print", &row), row);
    }

    #[test]
    fn fetch_bodies_and_headers_are_redacted_only_for_fetch_results() {
        let row = Row::from([
            ("data".to_owned(), "private-body".to_owned()),
            ("http-headers".to_owned(), "Set-Cookie: private-token".to_owned()),
            ("status".to_owned(), "finished".to_owned()),
        ]);
        let redacted = redact_command_row("/tool/fetch", &row);
        assert_eq!(redacted.get("data").unwrap(), "<redacted>");
        assert_eq!(redacted.get("http-headers").unwrap(), "<redacted>");
        assert_eq!(redacted.get("status").unwrap(), "finished");
        assert_eq!(redact_command_row("/unrelated/print", &row), row);
    }

    #[test]
    fn command_redaction_hides_snmp_community_names() {
        let row = Row::from([
            ("name".to_string(), "community-secret".to_string()),
            ("addresses".to_string(), "0.0.0.0/0".to_string()),
        ]);

        let redacted = redact_command_row("/snmp/community/print", &row);

        assert_eq!(redacted.get("name").map(String::as_str), Some("<redacted>"));
        assert_eq!(redacted.get("addresses").map(String::as_str), Some("0.0.0.0/0"));
    }

    #[test]
    fn file_content_redaction_is_specific_to_its_command() {
        for (command, field) in [
            ("/file/read", "data"),
            ("/file/print", "contents"),
            ("/file/get", "ret"),
        ] {
            let row = Row::from([(field.to_string(), "exported-credentials".to_string())]);
            assert_eq!(
                redact_command_row(command, &row).get(field).map(String::as_str),
                Some("<redacted>")
            );
            assert_eq!(redact_command_row("/other/print", &row), row);
        }
    }

    #[test]
    fn otp_generation_scalar_redaction_is_scoped_to_credential_generation() {
        let row = Row::from([("ret".to_owned(), "generated-credential".to_owned())]);
        assert_eq!(
            redact_command_row("/certificate/scep-server/otp/generate", &row)["ret"],
            "<redacted>"
        );
        assert_eq!(redact_command_row("/system/identity/get", &row), row);
    }

    #[test]
    fn sensitive_key_detection_normalizes_common_routeros_spellings() {
        for key in [
            "password",
            "on-backup",
            "On_Master",
            "on-fail",
            "New-Password",
            "client_secret",
            "private-key",
            "preshared_key",
            "auth-key",
            "Community",
            "cak",
            "ckn",
            "key-val",
            "passphrase",
            "PIN",
            "sim-pin",
            "reconfigure-key",
            "Reconfigure_Key",
            "tcp-md5-key",
            "TCP_MD5_KEY",
        ] {
            assert!(is_sensitive_key(key), "expected {key:?} to be sensitive");
        }
        assert!(!is_sensitive_key("public-key"));
        assert!(!is_sensitive_key("identity"));
        assert!(contains_ascii(b"prefix-secret-suffix", b"secret"));
        assert!(!contains_ascii(b"public", b"secret"));
    }

    #[test]
    fn row_redaction_preserves_keys_and_non_secret_values() {
        let row = Row::from([
            ("user".to_string(), "admin".to_string()),
            ("private-key".to_string(), "key-material".to_string()),
        ]);

        assert_eq!(
            redact_row(&row),
            BTreeMap::from([
                ("private-key".to_string(), "<redacted>".to_string()),
                ("user".to_string(), "admin".to_string()),
            ])
        );
        assert_eq!(redact_command_row("/system/identity/print", &row), redact_row(&row));
    }

    #[test]
    fn protocol_authentication_keys_are_redacted_in_command_rows() {
        for (command, key) in [
            ("/ip/dhcp-client/print", "reconfigure-key"),
            ("/ip/dhcp-server/lease/print", "reconfigure-key"),
            ("/routing/bgp/peer/print", "tcp-md5-key"),
        ] {
            let row = Row::from([
                (key.to_owned(), "authentication-material".to_owned()),
                (".id".to_owned(), "*1".to_owned()),
            ]);
            let redacted = redact_command_row(command, &row);
            assert_eq!(redacted[key], "<redacted>");
            assert_eq!(redacted[".id"], "*1");
        }
    }

    #[test]
    fn captured_packet_payloads_are_redacted_without_hiding_packet_metadata() {
        for (command, field) in [
            ("/tool/sniffer/packet/print", "data"),
            ("/tool/sniffer/quick", "data"),
            ("/tool/sniffer/packet/get", "ret"),
        ] {
            let raw = Row::from([
                (field.to_owned(), "captured-authentication-material".to_owned()),
                ("interface".to_owned(), "ether2".to_owned()),
            ]);
            let redacted = redact_command_row(command, &raw);
            assert_eq!(redacted[field], "<redacted>");
            assert_eq!(redacted["interface"], "ether2");
        }
    }
    #[test]
    fn serial_modem_commands_and_rip_key_material_are_redacted_without_hiding_ids() {
        let row = Row::from([
            ("key".into(), "private-rip-key".into()),
            ("key-id".into(), "1".into()),
            ("modem-init".into(), "private-modem-credential".into()),
        ]);
        let redacted = redact_row(&row);
        assert_eq!(redacted.get("key").map(String::as_str), Some("<redacted>"));
        assert_eq!(redacted.get("modem-init").map(String::as_str), Some("<redacted>"));
        assert_eq!(redacted.get("key-id").map(String::as_str), Some("1"));
        assert!(!is_sensitive_key("key-id"));
    }
}
