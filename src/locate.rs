//! Where a parser's files are, and what every parser does with them.

use std::io::Read;

use forensic_rs::core::fs::walk::WalkOptions;
use forensic_rs::prelude::*;

/// The files of one parser, with how each was found.
pub(crate) struct Located {
    pub files: Vec<(FPathBuf, FoundBy)>,
    /// Whether the run's catalog found them.
    pub by_catalog: bool,
    pub errors: Vec<ForensicError>,
}

/// Through the run's catalog when it has `definition`, else with `own_search`.
pub(crate) fn locate_files(
    ctx: &ParseContext<'_>,
    fs: &dyn FileSystem,
    definition: &'static str,
    own_search: impl FnOnce(&dyn FileSystem) -> (Vec<(FPathBuf, FoundBy)>, Vec<ForensicError>),
) -> ForensicResult<Located> {
    let has_definition = ctx
        .sources()
        .catalog()
        .is_some_and(|catalog| catalog.get(definition).is_some());
    if !has_definition {
        let (files, errors) = own_search(fs);
        return Ok(Located {
            files,
            by_catalog: false,
            errors,
        });
    }
    let located = ctx.locate_artifact_files(&[definition])?;
    let mut errors = located.errors;
    errors.extend(located.unresolved.into_iter().map(|u| {
        ForensicError::other(
            "catalog",
            format!(
                "{definition}: source {:?} was not searched: {}",
                u.source, u.reason
            ),
        )
    }));
    Ok(Located {
        files: located
            .files
            .into_iter()
            .map(|f| (f.path, f.found_by))
            .collect(),
        by_catalog: true,
        errors,
    })
}

/// The most files one search keeps: the list is what grows with the evidence.
pub(crate) const MAX_FOUND: usize = 1_000_000;

/// Every file under `root` that `wanted` accepts, with the listing errors met. Stops when the
/// run is cancelled.
pub(crate) fn walk_files(
    fs: &dyn FileSystem,
    root: &str,
    depth: u32,
    wanted: impl Fn(&str) -> bool,
    cancellation: &CancellationToken,
    errors: &mut Vec<ForensicError>,
) -> Vec<FPathBuf> {
    walk_capped(fs, root, depth, wanted, MAX_FOUND, cancellation, errors)
}

fn walk_capped(
    fs: &dyn FileSystem,
    root: &str,
    depth: u32,
    wanted: impl Fn(&str) -> bool,
    max: usize,
    cancellation: &CancellationToken,
    errors: &mut Vec<ForensicError>,
) -> Vec<FPathBuf> {
    let opts = WalkOptions::default()
        .with_max_depth(Some(depth))
        .with_skip_errors(false);
    let mut found = Vec::new();
    let mut walk = fs.walk(FPath::new(root), &opts);
    while !cancellation.is_cancelled() {
        match walk.next() {
            Some(Ok(e)) if e.file_type == VFileType::File && wanted(e.path.as_str()) => {
                if found.len() >= max {
                    errors.push(ForensicError::limit_exceeded(
                        "search.files",
                        LimitExceeded::EntriesPerContainer {
                            at: max as u64 + 1,
                            max: max as u64,
                        },
                    ));
                    break;
                }
                found.push(e.path);
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => errors.push(e),
            None => break,
        }
    }
    found.sort();
    found
}

/// A path without its leading `/` or drive: a catalog, a search and a listing spell the same
/// file differently. Compare these, never the raw strings.
pub(crate) fn canonical(path: &str) -> &str {
    let path = path.trim_start_matches('/');
    let path = match path.as_bytes() {
        [_, b':', ..] => &path[2..],
        _ => path,
    };
    path.trim_start_matches('/')
}

/// The subdirectories of `parent`.
pub(crate) fn subdirectories(
    fs: &dyn FileSystem,
    parent: &str,
    errors: &mut Vec<ForensicError>,
) -> Vec<FPathBuf> {
    let entries = match fs.read_dir(FPath::new(parent)) {
        Ok(entries) => entries,
        // An absent folder is the caller's normal case.
        Err(e) if e.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            errors.push(e.with_path(parent.to_string()));
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        match entry {
            Ok(e) if e.file_type == VFileType::Directory => out.push(e.path),
            Ok(_) => {}
            Err(e) => errors.push(e),
        }
    }
    out
}

/// Every directory `names` below `root`, each name matched ignoring case: a collection copied
/// onto a case-sensitive filesystem keeps whatever case Windows used, even both `System32` and
/// `system32`. Without a `C:` folder the source is read from its root, so that paths are spelled
/// as an inventory or a lock names them, even where `C:/…` would open too.
pub(crate) fn resolve_dirs(fs: &dyn FileSystem, root: &str, names: &[&str]) -> Vec<FPathBuf> {
    // What can't be listed here is met again, and reported, by whoever reads it.
    let mut errors = Vec::new();
    let root = match root {
        "C:" if fs.read_dir(FPath::new("")).is_ok() && !has_drive_folder(fs, &mut errors) => "",
        _ => root,
    };
    errors.clear();
    let mut at = vec![FPathBuf::from(root)];
    for name in names {
        let mut next = Vec::new();
        for folder in &at {
            next.extend(
                subdirectories(fs, folder.as_str(), &mut errors)
                    .into_iter()
                    .filter(|d| {
                        d.as_path()
                            .file_name()
                            .is_some_and(|n| n.eq_ignore_ascii_case(name))
                    }),
            );
        }
        at = next;
    }
    at.sort();
    at
}

fn has_drive_folder(fs: &dyn FileSystem, errors: &mut Vec<ForensicError>) -> bool {
    // As text: `FPath` takes `C:` for a drive, which has no file name.
    subdirectories(fs, "", errors).iter().any(|d| {
        d.as_str()
            .trim_matches('/')
            .rsplit('/')
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("C:"))
    })
}

/// Whether the source is a Windows volume, whose artifacts are in their standard places.
/// Anything else is a collection with its own layout, to be searched by name.
pub(crate) fn is_windows_volume(fs: &dyn FileSystem) -> bool {
    !resolve_dirs(fs, "C:", &["Windows"]).is_empty()
}

/// The whole file, unless it is larger than `max` bytes.
pub(crate) fn read_bounded(fs: &dyn FileSystem, path: &FPath, max: u64) -> ForensicResult<Vec<u8>> {
    let over = |at| {
        ForensicError::limit_exceeded("read", LimitExceeded::MaterializedBytes { at, max })
            .with_path(path.to_string())
    };
    let size = fs.metadata(path)?.size;
    if size > max {
        return Err(over(size));
    }
    let mut out = Vec::new();
    // The declared size is evidence: read no further than the limit whatever it says.
    fs.open(path)?
        .take(max.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| ForensicError::from(e).with_path(path.to_string()))?;
    if out.len() as u64 > max {
        return Err(over(out.len() as u64));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use forensic_rs::utils::testing::InMemoryVirtualFileSystem;

    use super::*;

    #[test]
    fn a_search_that_stops_at_its_limit_says_so() {
        let mut fs = InMemoryVirtualFileSystem::new();
        for name in ["a", "b", "c"] {
            fs.add_file(format!("d/{name}"), "x");
        }
        let mut errors = Vec::new();
        let found = walk_capped(
            &fs,
            "d",
            1,
            |_| true,
            2,
            &CancellationToken::new(),
            &mut errors,
        );
        assert_eq!(found.len(), 2);
        assert!(errors.iter().any(|e| e.limit().is_some()), "{errors:?}");
    }
}
