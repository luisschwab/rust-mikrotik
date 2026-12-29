// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured scripting variables and deliberate secret access.

use mikrotik_types::Row;
use mikrotik_types::api::system::ScriptEnvironment;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::script::ScriptVariableName;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    version: String,
    rows: Vec<Row>,
}

#[test]
fn captured_environment_preserves_private_values_without_public_disclosure() {
    let capture: Capture = serde_json::from_str(include_str!("fixtures/chr-script-environment.json")).unwrap();
    assert_eq!(capture.version, "7.24.5");
    for row in capture.rows {
        let value = deserialize::<ScriptEnvironment>(&row).unwrap();
        assert_eq!(value.name.as_ref().unwrap().to_string(), "auditRootExecute");
        assert_eq!(value.value.as_ref().unwrap().expose_secret(), b"audit-execute");
        assert!(!format!("{value:?}").contains("audit-execute"));
        let serialized = serde_json::to_value(value).unwrap();
        assert!(serialized.get(".id").is_some());
        assert!(serialized.get("name").is_some());
        assert!(serialized.get("value").is_none());
        assert!(!serialized.to_string().contains("audit-execute"));
    }
}

#[test]
fn variable_names_and_wire_values_do_not_guess_scripting_value_types() {
    assert!("".parse::<ScriptVariableName>().is_err());
    for name in ["auditVariable", "a spaced variable", "ip-address"] {
        let value = name.parse::<ScriptVariableName>().unwrap();
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            serde_json::to_string(name).unwrap()
        );
    }
    for wire in ["", "true", "42", "audit;fixture", "secret-test-value"] {
        let row = Row::from([("name".into(), "auditValue".into()), ("value".into(), wire.into())]);
        let value = deserialize::<ScriptEnvironment>(&row).unwrap();
        assert_eq!(value.value.unwrap().expose_secret(), wire.as_bytes());
    }
}
