// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete user response models for offline native replay.

use mikrotik_types::api::user::ActiveUser;
use mikrotik_types::api::user::SshKey;
use mikrotik_types::api::user::SshPrivateKey;
use mikrotik_types::api::user::User;
use mikrotik_types::api::user::UserAaa;
use mikrotik_types::api::user::UserGroup;
use mikrotik_types::api::user::UserSettings;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<User>("/user/print", "user.user"),
        entry::<ActiveUser>("/user/active/print", "user.active-user"),
        entry::<SshKey>("/user/ssh-keys/print", "user.ssh-key"),
        entry::<SshPrivateKey>("/user/ssh-keys/private/print", "user.ssh-private-key"),
        entry::<UserGroup>("/user/group/print", "user.user-group"),
        entry::<UserAaa>("/user/aaa/print", "user.user-aaa"),
        entry::<UserSettings>("/user/settings/print", "user.user-settings"),
    ]
}
