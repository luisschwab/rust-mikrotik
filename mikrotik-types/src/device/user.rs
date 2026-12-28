// SPDX-License-Identifier: MIT OR Apache-2.0

//! Accounts, groups, sessions and SSH keys.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::user::ActiveUser;
use crate::api::user::SshKey;
use crate::api::user::SshPrivateKey;
use crate::api::user::User;
use crate::api::user::UserAaa;
use crate::api::user::UserGroup;
use crate::api::user::UserSettings;

/// Endpoint snapshots collected from the `/user` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UserSnapshot {
    /// `/user/active/print` rows.
    pub active_users: EndpointSnapshot<Vec<ActiveUser>>,
    /// `/user/ssh-keys/print` rows.
    pub ssh_keys: EndpointSnapshot<Vec<SshKey>>,
    /// Private SSH key metadata with endpoint-local failures preserved.
    pub ssh_private_keys: EndpointSnapshot<Vec<SshPrivateKey>>,
    /// `/user/print` rows.
    pub users: EndpointSnapshot<Vec<User>>,
    /// `/user/aaa/print` rows.
    pub user_aaa: EndpointSnapshot<Vec<UserAaa>>,
    /// `/user/group/print` rows.
    pub user_groups: EndpointSnapshot<Vec<UserGroup>>,
    /// `/user/settings/print` rows.
    pub user_settings: EndpointSnapshot<Vec<UserSettings>>,
}
