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

/// Every file under `root` that `wanted` accepts, with the listing errors met.
pub(crate) fn walk_files(
    fs: &dyn FileSystem,
    root: &str,
    depth: u32,
    wanted: impl Fn(&str) -> bool,
    errors: &mut Vec<ForensicError>,
) -> Vec<FPathBuf> {
    let opts = WalkOptions::default()
        .with_max_depth(Some(depth))
        .with_skip_errors(false);
    let mut found = Vec::new();
    for item in fs.walk(FPath::new(root), &opts) {
        match item {
            Ok(e) if e.file_type == VFileType::File && wanted(e.path.as_str()) => {
                found.push(e.path)
            }
            Ok(_) => {}
            Err(e) => errors.push(e),
        }
    }
    found.sort();
    found
}

/// The subdirectories of `parent`.
pub(crate) fn subdirectories(
    fs: &dyn FileSystem,
    parent: &str,
    errors: &mut Vec<ForensicError>,
) -> Vec<FPathBuf> {
    // An absent folder is the caller's normal case.
    let Ok(entries) = fs.read_dir(FPath::new(parent)) else {
        return Vec::new();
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

/// The directory `names` below `root`, each name matched ignoring case: a collection copied onto
/// a case-sensitive filesystem keeps whatever case Windows used.
pub(crate) fn resolve_dir(fs: &dyn FileSystem, root: &str, names: &[&str]) -> Option<FPathBuf> {
    let mut at = FPathBuf::from(root);
    let mut errors = Vec::new();
    for name in names {
        at = subdirectories(fs, at.as_str(), &mut errors)
            .into_iter()
            .find(|d| {
                d.as_path()
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })?;
    }
    Some(at)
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
