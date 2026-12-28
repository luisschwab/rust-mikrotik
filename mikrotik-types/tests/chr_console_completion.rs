// SPDX-License-Identifier: MIT OR Apache-2.0

//! API completion alternatives omitted by abbreviated `RouterOS` syntax grammar.

use mikrotik_types::Row;
use mikrotik_types::api::console::ConsoleCompletion;
use mikrotik_types::deserialize;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    version: String,
    request: String,
    rows: Vec<Row>,
}

#[test]
fn captured_console_completions_decode_strictly_and_keep_negative_preferences() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-console-completion.json")).unwrap();
    let mut hidden = 0;
    for capture in captures.into_iter().filter(|capture| capture.request == "completion") {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            let typed: ConsoleCompletion = deserialize(&row).unwrap();
            let serialized = serde_json::to_value(&typed).unwrap();
            assert!(row.keys().all(|field| serialized.get(field).is_some()));
            let restored: ConsoleCompletion = serde_json::from_value(serialized).unwrap();
            assert_eq!(restored, typed);
            if typed.preference == Some(-1) {
                hidden += 1;
                assert_eq!(typed.show, Some(false));
            }
        }
    }
    assert!(hidden > 0);
}

#[test]
fn completion_metadata_rejects_invalid_boolean_and_numeric_shapes() {
    for (field, value) in [("show", "perhaps"), ("offset", "-1"), ("preference", "fast")] {
        assert!(deserialize::<ConsoleCompletion>(&Row::from([(field.into(), value.into())])).is_err());
    }
}
