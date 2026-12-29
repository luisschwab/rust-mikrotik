// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve restored menu families independently of the surrounding version batch.

use std::collections::BTreeSet;
use std::collections::VecDeque;

use mikrotik_qemu_runner::ScenarioConfig;

use super::MenuBatchOptions;
use super::MenuFamily;
use super::engine::FamilyResult;
use super::finish_inventory;
use super::group_menu_inventories;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;

/// Resume only complete families whose checkpoint includes every requested operation.
pub(super) fn resume(
    version: &str,
    options: &MenuBatchOptions,
    pending: &mut VecDeque<(MenuFamily, BTreeSet<String>)>,
    report: &mut SchemaAuditReport,
    resumed_evidence: &mut SchemaAuditReport,
) -> Result<()> {
    let Some(checkpoints) = &options.checkpoints else {
        return Ok(());
    };
    let mut resumed = BTreeSet::new();
    for family in &options.families {
        if let Some(saved) = checkpoints
            .load(version, &format!("menu:{}", family.menu()))
            .map_err(Error::Io)?
        {
            let paths: BTreeSet<_> = saved
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .map(|entry| entry.command.as_str())
                .collect();
            if family
                .operations()
                .iter()
                .all(|operation| paths.contains(family.operation_path(operation).as_str()))
            {
                resumed.insert(*family);
                resumed_evidence.merge(saved);
            }
        }
    }
    group_menu_inventories(resumed_evidence);
    report.clone_from(resumed_evidence);
    pending.retain(|(family, _)| !resumed.contains(family));
    Ok(())
}

/// Save after the operation engine finishes its cleanup, including failed attempts.
pub(super) fn save(config: &ScenarioConfig, options: &MenuBatchOptions, family: &FamilyResult) -> Result<()> {
    let Some(checkpoints) = &options.checkpoints else {
        return Ok(());
    };
    let mut saved = family.report.clone();
    finish_inventory(&mut saved, config, family.commands.clone());
    checkpoints
        .save(
            config.devices[0].version.as_str(),
            &format!("menu:{}", family.statistics.family.menu()),
            &saved,
        )
        .map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;
    use std::fs;

    use super::*;
    use crate::schema_audit::checkpoint::Checkpoints;
    use crate::schema_audit::inventory::CommandCoverage;
    use crate::schema_audit::inventory::CommandExercise;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::empty_coverage;

    #[test]
    fn completed_families_resume_but_partial_contracts_do_not() {
        check_family_resume(MenuFamily::IpPool);
        check_family_resume(MenuFamily::ScriptEnvironment);
    }

    /// Associated root commands must match their actual paths, just like local operations.
    fn check_family_resume(family: MenuFamily) {
        let root = std::env::temp_dir().join(format!("chr-family-checkpoint-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let checkpoints = Checkpoints::new(root.join("checkpoints"), &root, b"family", false).unwrap();
        let config = ScenarioConfig::default();
        let version = config.devices[0].version.as_str();
        let mut saved = SchemaAuditReport::default();
        let commands = checked_commands(family);
        finish_inventory(&mut saved, &config, commands);
        checkpoints
            .save(version, &format!("menu:{}", family.menu()), &saved)
            .unwrap();
        let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap())
            .with_families([family])
            .with_checkpoints(checkpoints.clone());
        let pending = || VecDeque::from([(family, family.operations().into_iter().map(str::to_owned).collect())]);
        let mut work = pending();
        let mut report = SchemaAuditReport::default();
        let mut resumed = SchemaAuditReport::default();
        resume(version, &options, &mut work, &mut report, &mut resumed).unwrap();
        assert!(work.is_empty());
        assert_eq!(report, saved);
        assert_eq!(resumed, saved);
        saved.inventories[0].commands.pop();
        checkpoints
            .save(version, &format!("menu:{}", family.menu()), &saved)
            .unwrap();
        let mut work = pending();
        resume(
            version,
            &options,
            &mut work,
            &mut SchemaAuditReport::default(),
            &mut SchemaAuditReport::default(),
        )
        .unwrap();
        assert_eq!(work.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    fn checked_commands(family: MenuFamily) -> Vec<CommandCoverage> {
        family
            .operations()
            .into_iter()
            .map(|operation| {
                let mut entry = empty_coverage(family.operation_path(operation), CommandOrigin::Fixture);
                entry.exercise = CommandExercise::CheckedNoOp { assertions: 1 };
                entry.assertions = 1;
                entry
            })
            .collect()
    }

    #[test]
    fn partial_and_full_resume_match_the_fresh_inventory() {
        let root = std::env::temp_dir().join(format!("chr-grouped-checkpoint-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let checkpoints = Checkpoints::new(root.join("checkpoints"), &root, b"grouped", false).unwrap();
        let config = ScenarioConfig::default();
        let version = config.devices[0].version.as_str();
        let families = [MenuFamily::IpPool, MenuFamily::AddressList];
        let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap())
            .with_families(families)
            .with_checkpoints(checkpoints.clone());
        let mut fresh = SchemaAuditReport::default();
        finish_inventory(
            &mut fresh,
            &config,
            families.into_iter().flat_map(checked_commands).collect(),
        );
        for family in families {
            let mut saved = SchemaAuditReport::default();
            finish_inventory(&mut saved, &config, checked_commands(family));
            checkpoints
                .save(version, &format!("menu:{}", family.menu()), &saved)
                .unwrap();
            let mut pending = families
                .into_iter()
                .map(|item| (item, item.operations().into_iter().map(str::to_owned).collect()))
                .collect();
            let mut report = SchemaAuditReport::default();
            let mut resumed = SchemaAuditReport::default();
            resume(version, &options, &mut pending, &mut report, &mut resumed).unwrap();
            if family == MenuFamily::IpPool {
                assert_eq!(pending.len(), 1);
                finish_inventory(&mut report, &config, checked_commands(MenuFamily::AddressList));
                assert_eq!(resumed, saved);
            } else {
                assert!(pending.is_empty());
                assert_eq!(resumed, fresh);
            }
            assert_eq!(report, fresh);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
