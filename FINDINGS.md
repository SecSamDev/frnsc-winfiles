# Findings

## Status

| Area | State | Notes |
|---|---|---|
| Recycle Bin, PowerShell history, scheduled tasks | implemented | not pushed; no GitHub repo yet |

## Pending

- `frnsc-pipeline` does not run these parsers yet (the maintainer has not decided).
- The XP `INFO2` reader and the v1 `$I` reader have only synthetic tests.
- Stock Windows `Tree` keys raise three anomalies at once (see README); deciding whether to mark
  them differently is open.
- Path lists, one bin folder's listing and the two sides of the task join are held in memory
  (tasks bounded at 100,000; the path lists are not bounded).
- Review minors left open: BOM-less UTF-16 history is read as UTF-8; task path case folding is
  ASCII only; `C:` is assumed as the system volume; the name-search walks run whenever nothing is
  found and ignore cancellation in the tasks parser; XP `Dc<n>` folder contents are not skipped;
  `False`/`TRUE` task booleans are not recognised; an 800-byte `INFO2` record with an empty
  Unicode path is labelled `info2_ansi`.

## Findings

- 2026-12-22: `TaskCache\Tasks\{GUID}\Hash` is the SHA-256 of the task file **without** its UTF-16
  BOM. Checked against about 1,500 tasks on five hosts.
- 2026-12-22: the `Actions` (versions seen on those hosts) and `DynamicInfo` layouts decoded every
  task there without an error or a mismatch.
- 2026-12-22: forensic-rs's catalog name fallback (`file_name_patterns`) turns `Tasks\**10` into the
  file-name pattern `**10`, matching any file whose name ends in "10". The tasks parser does not use
  the catalog. Unfixed upstream.
