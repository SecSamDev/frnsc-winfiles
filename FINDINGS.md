# Findings

## Status

| Area | State | Notes |
|---|---|---|
| Recycle Bin, PowerShell history, scheduled tasks | implemented | on GitHub as `ForensicRS/frnsc-winfiles` |

## Pending

- Path lists and the two sides of the task join are held in memory (tasks bounded at 100,000,
  searches and bin folder listings at 1,000,000 files).
- `C:` is assumed as the system volume. The pipeline's image volumes have no `C:`; the parsers
  and the hive reader still find their files there (frnsc-pipeline `tests/winfiles.rs`).
- Second review minors left open: `SysWOW64` and `Windows.old` tasks say `located_by` =
  `file_name`; any `$R*` name counts as orphan content and `Dc<n>` content without an `INFO2`
  entry is not reported; `artifact.path` is spelled differently with and without a catalog (history takes the
  catalog's); a
  name search keeps every visited folder in memory.
- UTF-16 history without a BOM is only recognised when its first two characters are Latin-1.

## Findings

- 2026-12-22: `TaskCache\Tasks\{GUID}\Hash` is the SHA-256 of the task file **without** its UTF-16
  BOM. Checked against about 700 task files on four hosts.
- 2026-12-22: the `Actions` (versions seen on those hosts) and `DynamicInfo` layouts decoded every
  task there without an error or a mismatch.
- 2026-12-22: forensic-rs's catalog name fallback (`file_name_patterns`) turns `Tasks\**10` into the
  file-name pattern `**10`, matching any file whose name ends in "10". The tasks parser does not use
  the catalog. Fixed on forensic-rs branch `fix/globstar-depth-pattern` (2026-12-23), not released;
  until then a pipeline lock over a source with no task file in its usual place picks up such files.
- 2026-12-22: the version 1 `$I` reader was checked on three real Windows 7 era files, resident in
  their `$MFT`s: no errors, and a deleted folder's size agreed with the files listed inside it.
- 2026-12-22: the XP `INFO2` reader was checked on the NIST "Hacking Case" image: four entries, no
  errors, matching its answer key's count. Each recorded size is the `Dc<n>` file's length rounded
  up to 512 bytes.
- 2026-12-22: paths from a filesystem walk can lack the `C:` that `resolve_dir` paths carry (seen
  behind `ChRootFileSystem`), so never compare the two as strings. Until this was fixed every
  standard task file was reported twice on real evidence, which synthetic `C:/` fixtures did not
  show.
