// SPDX-License-Identifier: MIT OR Apache-2.0

//! Failed session startup retains its family plan and has a finite retry budget.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;

use super::MenuFamily;
use crate::Error;

/// The exact family and unresolved operations selected before session startup.
pub(super) type FamilyPlan = (MenuFamily, BTreeSet<String>);

/// Connection failure with the work that has not yet executed.
pub(super) struct FailedWorker {
    /// Preserve operations rather than consuming a different pending family.
    pub plan: FamilyPlan,
    /// Structured transport or authentication failure.
    pub error: Error,
}

/// Each family receives at most three connection attempts, even if peers succeed.
#[derive(Default)]
pub(super) struct RetryPlans {
    /// Failed attempts already consumed per distinct menu.
    attempts: BTreeMap<MenuFamily, usize>,
}

impl RetryPlans {
    /// Retry the complete unexecuted plan ahead of new work; never retry mutations.
    pub(super) fn requeue(&mut self, plan: FamilyPlan, pending: &mut VecDeque<FamilyPlan>) -> bool {
        let attempts = self.attempts.entry(plan.0).or_default();
        *attempts += 1;
        if *attempts >= 3 {
            tracing::warn!(
                menu = plan.0.menu(),
                "family connection retry budget exhausted; operations remain unresolved"
            );
            return false;
        }
        pending.push_front(plan);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_startup_preserves_selected_operations_and_other_pending_families() {
        let failed = (
            MenuFamily::KidControl,
            BTreeSet::from(["pause".into(), "resume".into()]),
        );
        let peer = (MenuFamily::Ethernet, BTreeSet::from(["get".into()]));
        let mut pending = VecDeque::from([peer.clone()]);
        let mut retries = RetryPlans::default();
        assert!(retries.requeue(failed.clone(), &mut pending));
        assert_eq!(pending.pop_front(), Some(failed.clone()));
        assert_eq!(pending.front(), Some(&peer));
        assert!(retries.requeue(failed.clone(), &mut pending));
        assert_eq!(pending.pop_front(), Some(failed.clone()));
        assert!(!retries.requeue(failed, &mut pending));
        assert_eq!(pending, VecDeque::from([peer.clone()]));
        // Another family's successful scheduling cannot replenish the first family's budget.
        assert!(retries.requeue(peer.clone(), &mut pending));
        assert_eq!(pending.pop_front(), Some(peer));
    }
}
