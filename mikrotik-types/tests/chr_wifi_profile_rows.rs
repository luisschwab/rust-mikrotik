// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode Wi-Fi controller profiles configured on CHR without radio hardware.

use mikrotik_types::Row;
use mikrotik_types::api::interface::WifiAaaProfile;
use mikrotik_types::api::interface::WifiAccessListRule;
use mikrotik_types::api::interface::WifiChannelProfile;
use mikrotik_types::api::interface::WifiConfigurationProfile;
use mikrotik_types::api::interface::WifiDatapathProfile;
use mikrotik_types::api::interface::WifiInterworkingProfile;
use mikrotik_types::api::interface::WifiNetworkProfile;
use mikrotik_types::api::interface::WifiProvisioningRule;
use mikrotik_types::api::interface::WifiSecurityProfile;
use mikrotik_types::api::interface::WifiSteeringProfile;
use mikrotik_types::deserialize;
use serde::Deserialize;

#[derive(Deserialize)]
struct DisabledProfileCapture {
    router_os_version: String,
    command: String,
    row: Row,
}

#[test]
fn native_disabled_profiles_decode_the_flag_and_reject_malformed_values() {
    let captures: Vec<DisabledProfileCapture> =
        serde_json::from_str(include_str!("fixtures/chr-wifi-disabled-profiles.json")).unwrap();
    assert_eq!(captures.len(), 6);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "7.20.7" | "7.24.5"));
        let flag = match capture.command.as_str() {
            "/interface/wifi/aaa/print" => deserialize::<WifiAaaProfile>(&capture.row).unwrap().disabled,
            "/interface/wifi/steering/print" => deserialize::<WifiSteeringProfile>(&capture.row).unwrap().disabled,
            "/interface/wifi/interworking/print" => {
                deserialize::<WifiInterworkingProfile>(&capture.row).unwrap().disabled
            }
            command => panic!("unexpected captured profile {command}"),
        };
        assert_eq!(flag, Some(true));
    }
    let malformed = Row::from([("disabled".into(), "sometimes".into())]);
    assert!(deserialize::<WifiAaaProfile>(&malformed).is_err());
    assert!(deserialize::<WifiSteeringProfile>(&malformed).is_err());
    assert!(deserialize::<WifiInterworkingProfile>(&malformed).is_err());
}

#[test]
fn configured_wifi_profiles_decode_inherited_fields_and_validate_state() {
    let channel = deserialize::<WifiChannelProfile>(&Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-wifi-channel".to_owned()),
        ("band".to_owned(), "2ghz-ax".to_owned()),
        ("frequency".to_owned(), "2412".to_owned()),
        ("width".to_owned(), "20mhz".to_owned()),
    ]))
    .unwrap();
    assert_eq!(channel.frequency.as_deref(), Some("2412"));
    assert_eq!(channel.band.as_deref(), Some("2ghz-ax"));

    let datapath = deserialize::<WifiDatapathProfile>(&Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("name".to_owned(), "audit-wifi-datapath".to_owned()),
        ("bridge".to_owned(), "audit-bridge".to_owned()),
        ("client-isolation".to_owned(), "true".to_owned()),
    ]))
    .unwrap();
    assert_eq!(datapath.bridge.unwrap().to_string(), "audit-bridge");
    assert_eq!(datapath.client_isolation, Some(true));
    assert!(deserialize::<WifiDatapathProfile>(&Row::from([("client-isolation".into(), "maybe".into())])).is_err());

    let configuration = deserialize::<WifiConfigurationProfile>(&Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("name".to_owned(), "audit-wifi-config".to_owned()),
        ("ssid".to_owned(), "audit-wifi".to_owned()),
        ("channel".to_owned(), "audit-wifi-channel".to_owned()),
        ("channel.band".to_owned(), "2ghz-ax".to_owned()),
        ("channel.frequency".to_owned(), "2412".to_owned()),
        ("channel.width".to_owned(), "20mhz".to_owned()),
        ("datapath".to_owned(), "audit-wifi-datapath".to_owned()),
        ("datapath.bridge".to_owned(), "audit-bridge".to_owned()),
    ]))
    .unwrap();
    assert_eq!(configuration.ssid.as_deref(), Some("audit-wifi"));
    assert_eq!(configuration.datapath_bridge.unwrap().to_string(), "audit-bridge");

    assert!(deserialize::<WifiChannelProfile>(&Row::from([("disabled".to_owned(), "perhaps".to_owned())])).is_err());
}

#[test]
fn additional_wifi_controller_rows_decode_and_keep_passphrases_private() {
    let aaa = deserialize::<WifiAaaProfile>(&Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-wifi-aaa".to_owned()),
        ("interim-update".to_owned(), "5m".to_owned()),
    ]))
    .unwrap();
    assert!(aaa.interim_update.is_some());
    assert!(deserialize::<WifiAaaProfile>(&Row::from([("interim-update".to_owned(), "nonsense".to_owned())])).is_err());

    let steering = deserialize::<WifiSteeringProfile>(&Row::from([
        ("name".to_owned(), "audit-wifi-steering".to_owned()),
        ("rrm".to_owned(), "true".to_owned()),
        ("wnm".to_owned(), "true".to_owned()),
    ]))
    .unwrap();
    assert_eq!(steering.rrm, Some(true));
    assert!(deserialize::<WifiSteeringProfile>(&Row::from([("wnm".to_owned(), "sometimes".to_owned())])).is_err());

    let interworking = deserialize::<WifiInterworkingProfile>(&Row::from([
        ("name".to_owned(), "audit-wifi-interworking".to_owned()),
        ("comment".to_owned(), "audit-wifi-interworking".to_owned()),
        ("domain-names".to_owned(), "audit.invalid,other.invalid".to_owned()),
    ]))
    .unwrap();
    assert_eq!(interworking.name.as_deref(), Some("audit-wifi-interworking"));
    assert_eq!(interworking.domain_names, ["audit.invalid", "other.invalid"]);

    let security = deserialize::<WifiSecurityProfile>(&Row::from([
        ("name".to_owned(), "audit-wifi-security".to_owned()),
        ("authentication-types".to_owned(), "wpa2-psk".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
        ("passphrase".to_owned(), "private-wifi-passphrase".to_owned()),
    ]))
    .unwrap();
    assert_eq!(security.disabled, Some(true));
    assert!(security.passphrase.is_some());
    assert!(!format!("{security:?}").contains("private-wifi-passphrase"));
    assert!(
        !serde_json::to_string(&security)
            .unwrap()
            .contains("private-wifi-passphrase")
    );

    let access = deserialize::<WifiAccessListRule>(&Row::from([
        ("mac-address".to_owned(), "02:00:00:00:40:90".to_owned()),
        ("action".to_owned(), "accept".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
    ]))
    .unwrap();
    assert!(access.mac_address.is_some());
    assert!(deserialize::<WifiAccessListRule>(&Row::from([("mac-address".to_owned(), "bad-mac".to_owned())])).is_err());

    let provisioning = deserialize::<WifiProvisioningRule>(&Row::from([
        ("action".to_owned(), "create-dynamic-enabled".to_owned()),
        ("master-configuration".to_owned(), "audit-wifi-config".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
    ]))
    .unwrap();
    assert_eq!(provisioning.master_configuration.as_deref(), Some("audit-wifi-config"));

    let network = deserialize::<WifiNetworkProfile>(&Row::from([
        ("ssid".to_owned(), "audit-wifi-network".to_owned()),
        ("managed".to_owned(), "false".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
    ]))
    .unwrap();
    assert_eq!(network.managed, Some(false));
    assert!(deserialize::<WifiNetworkProfile>(&Row::from([("managed".to_owned(), "maybe".to_owned())])).is_err());
}
