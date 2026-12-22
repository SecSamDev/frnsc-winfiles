# Findings

## Status

| Area | State | Notes |
|---|---|---|
| Recycle Bin, PowerShell history, scheduled tasks | implemented | not pushed; no GitHub repo yet |

## Pending

- `frnsc-pipeline` does not run these parsers yet (the maintainer has not decided).
- Path lists, one bin folder's listing and the two sides of the task join are held in memory
  (tasks bounded at 100,000, searches at 1,000,000 files; a bin folder's listing is not bounded).
- `C:` is assumed as the system volume. The name searches run whenever the standard places hold
  nothing, which scans the whole source even on a clean host. UTF-16 history without a BOM is only
  recognised when its first two characters are Latin-1.

## Findings

- 2026-12-22: `TaskCache\Tasks\{GUID}\Hash` is the SHA-256 of the task file **without** its UTF-16
  BOM. Checked against about 1,500 tasks on five hosts.
- 2026-12-22: the `Actions` (versions seen on those hosts) and `DynamicInfo` layouts decoded every
  task there without an error or a mismatch.
- 2026-12-22: forensic-rs's catalog name fallback (`file_name_patterns`) turns `Tasks\**10` into the
  file-name pattern `**10`, matching any file whose name ends in "10". The tasks parser does not use
  the catalog. Unfixed upstream.
- 2026-12-22: the version 1 `$I` reader was checked on three real Windows 7 era files, resident in
  their `$MFT`s: no errors, and a deleted folder's size agreed with the files listed inside it.
- 2026-12-22: the XP `INFO2` reader was checked on the NIST "Hacking Case" image: four entries, no
  errors, matching its answer key's count. Each recorded size is the `Dc<n>` file's length rounded
  up to 512 bytes.
