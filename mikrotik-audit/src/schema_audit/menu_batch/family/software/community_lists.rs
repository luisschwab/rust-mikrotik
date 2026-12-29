// SPDX-License-Identifier: MIT OR Apache-2.0

//! Named BGP community expressions on inactive owned rows.

use super::MenuFamily;

/// The three expression families share row operations and mutually exclusive match modes.
pub(in crate::schema_audit::menu_batch) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::CommunityList | MenuFamily::LargeCommunityList | MenuFamily::ExtendedCommunityList
    )
}

/// Each owned row has a distinct list name and a captured valid expression shape.
pub(in crate::schema_audit::menu_batch) fn attributes(
    family: MenuFamily,
    name: String,
    index: usize,
) -> Vec<(&'static str, String)> {
    let expression = match family {
        MenuFamily::CommunityList => format!("64512:{}", 100 + index),
        MenuFamily::LargeCommunityList => format!("64512:1:{}", 100 + index),
        MenuFamily::ExtendedCommunityList => format!("rt:64512:{}", 100 + index),
        _ => unreachable!("only community expression families are dispatched here"),
    };
    vec![("list", name), ("communities", expression)]
}

/// A changed expression remains inactive until an unrelated routing filter references it.
pub(in crate::schema_audit::menu_batch) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    let expression = match family {
        MenuFamily::CommunityList => "64512:200",
        MenuFamily::LargeCommunityList => "64512:2:200",
        MenuFamily::ExtendedCommunityList => "rt:64512:200",
        _ => return None,
    };
    Some(vec![("communities", expression.into()), ("disabled", "no".into())])
}
