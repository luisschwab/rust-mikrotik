// SPDX-License-Identifier: MIT OR Apache-2.0

//! Metadata returned by `/console/inspect` on supported `RouterOS` versions.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// One command-tree node returned by `request=child`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ConsoleNode {
    /// Whether this is the requested node or one of its children.
    #[serde(rename = "type")]
    pub relation: ConsoleNodeRelation,
    /// Name of the menu, command or argument.
    pub name: String,
    /// Node category reported by the console.
    pub node_type: ConsoleNodeKind,
}

/// Relationship between an inspected node and the requested path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleNodeRelation {
    /// The requested node.
    #[serde(rename = "self")]
    This,
    /// A directly contained node.
    Child,
}

/// Node categories in the console's command tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleNodeKind {
    /// Menu containing commands or other menus.
    Dir,
    /// Path containing commands or other paths.
    Path,
    /// Executable console command.
    Cmd,
    /// Command argument.
    Arg,
}

/// One grammar or help entry returned by `request=syntax`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ConsoleSyntax {
    /// Response kind, normally `syntax`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// Whether console normalization is disabled for this grammar node.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub nonorm: Option<bool>,
    /// Token or property name, when present.
    pub symbol: Option<String>,
    /// Grammar category, such as definition, collection or explanation.
    pub symbol_type: Option<String>,
    /// Nesting level in the returned grammar.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub nested: Option<u32>,
    /// Help text associated with the token.
    pub text: Option<String>,
}

/// Literal alternative or console metasyntax returned by `request=completion`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ConsoleCompletion {
    /// Response kind, normally `completion`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// Completed token; placeholders and expression markers are not literal fields.
    pub completion: Option<String>,
    /// Console presentation style, including `none` and `syntax-meta`.
    pub style: Option<String>,
    /// Console-reported replacement offset for this token.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub offset: Option<u32>,
    /// Ranking; negative preferences describe hidden wildcard alternatives.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub preference: Option<i32>,
    /// Whether this alternative is advertised by the console.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub show: Option<bool>,
    /// Explanation associated with the completed token.
    pub text: Option<String>,
}
