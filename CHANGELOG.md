# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- `windows.scheduled_tasks` declares the `WindowsScheduledTasks` definition, so a pipeline can
  plan it.
- A source without a `C:` folder is read without the drive, so paths are spelled as an inventory
  or a lock names them (frnsc-pipeline's locked runs refused every task file).
- A source with no task folder, no task file and no `TaskCache` no longer reports that the task
  checks were skipped.
- A history file that both a profile listing and the run's catalog find is read under the
  catalog's spelling, so a locked run, which knows only that one, no longer refuses it.
- Paths are compared whatever their spelling, so a catalog run no longer doubles history commands
  or orphan content; folders differing only by case are all read; a source without `C:` is read
  from its root; the task join stays fast with many unread folders.
- A collection with its own layout and a single `System32\Tasks` has that folder compared with
  `TaskCache`.

### Added

- Readers for Recycle Bin `$I` (versions 1 and 2) and `INFO2` files.
- `windows.recyclebin` parser.
- PSReadLine history reader and `windows.powershell.history` parser.
- Scheduled task XML reader.
- `TaskCache` reader: `Actions`, `DynamicInfo` and the `Tree`/`Tasks` keys.
- `windows.scheduled_tasks` parser: joins the task files with `TaskCache` and flags hidden,
  unregistered and tampered tasks.
- Fuzz targets for every reader.
- Depth and count limits are reported, never a silent cut; SYSTEM and service profile histories
  are read; Recycle Bin records are read one file at a time.
- Stock Windows leftover `Tree` keys are one anomaly, `stale_tree_key`.
- Task paths match ignoring any letter's case; BOM-less UTF-16 history is read; XP `Dc<n>`
  folder contents are ignored.
- A cancelled run stops searching and reading; a search keeps at most 1,000,000 files and says
  when it stops there.
- `INFO2` sizes are `recyclebin.size_on_disk`, not `file.size`: they are rounded to the disk's unit.
