// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded catalog image downloads.

use std::env;
use std::path::PathBuf;
use std::thread;

use super::Error;
use super::MAX_PARALLEL_CHR_DOWNLOADS;
use super::PROGRESS_REDRAW_INTERVAL;
use super::ROUTEROS_VERSIONS;
use super::Result;
use super::catalog;
use super::prepare_state_dirs;
use crate::catalog::ChrArch as RuntimeArch;
use crate::chr::DownloadProgressGroup;
use crate::chr::chr_archive_filename;
use crate::chr::ensure_chr_image;

/// Download every CHR image required by the catalog for the current host.
///
/// Images are retained in this crate's `.chr-cache/images` directory, so a
/// caller can cache that directory between runs. Downloads run in a bounded
/// rolling pool to shorten the initial cache population without opening an
/// unbounded number of connections to `MikroTik`.
///
/// # Errors
///
/// Returns an error if the local cache directory cannot be prepared, the host
/// architecture is unsupported, or an image cannot be downloaded and unpacked.
pub fn cache_catalog_images() -> Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    prepare_state_dirs(&root)?;

    let host_arch = RuntimeArch::host()?;
    let images = ROUTEROS_VERSIONS
        .iter()
        .copied()
        .map(|version| {
            let guest_arch = catalog::guest_arch(host_arch, version)?;
            Ok((version, guest_arch))
        })
        .collect::<Result<Vec<_>>>()?;
    let filename_width = images
        .iter()
        .map(|(version, arch)| chr_archive_filename(version.as_str(), *arch).chars().count())
        .max()
        .unwrap_or_default();
    let mut progress = DownloadProgressGroup::new(filename_width);

    let progress_handle = progress.handle();
    run_bounded_chr_tasks(
        images,
        |(version, guest_arch)| {
            let progress = progress_handle.clone();
            ensure_chr_image(&root, version.as_str(), guest_arch, Some(&progress))?;
            Ok(())
        },
        |should_wait| {
            progress.redraw()?;
            if should_wait {
                progress.wait_for_update(PROGRESS_REDRAW_INTERVAL);
            }
            Ok(())
        },
    )?;

    Ok(())
}

/// Run CHR work in a rolling pool, replacing each completed task immediately.
pub(super) fn run_bounded_chr_tasks<T>(
    tasks: impl IntoIterator<Item = T>,
    worker: impl Fn(T) -> Result<()> + Sync,
    mut update_progress: impl FnMut(bool) -> Result<()>,
) -> Result<()>
where
    T: Send,
{
    thread::scope(|scope| {
        let worker = &worker;
        let mut pending = tasks.into_iter();
        let mut active = pending
            .by_ref()
            .take(MAX_PARALLEL_CHR_DOWNLOADS)
            .map(|task| scope.spawn(move || worker(task)))
            .collect::<Vec<_>>();

        while !active.is_empty() {
            let completed = active.iter().position(thread::ScopedJoinHandle::is_finished);
            update_progress(completed.is_none())?;

            if let Some(completed) = completed {
                active
                    .swap_remove(completed)
                    .join()
                    .map_err(|_| Error::Tool("CHR image download worker panicked".to_owned()))??;
                if let Some(task) = pending.next() {
                    active.push(scope.spawn(move || worker(task)));
                }
            }
        }

        update_progress(false)
    })
}
