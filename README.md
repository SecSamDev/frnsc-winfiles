# frnsc-winfiles

Pure-Rust parsers for Windows file artifacts, built on
[forensic-rs](https://github.com/ForensicRS/forensic-rs) (`ArtifactParserFactory`).

| Parser | Reads | Records |
|---|---|---|
| `windows.recyclebin` | `$I` files (Vista and later), `INFO2` (XP) | one per deleted item, timed at deletion |
| `windows.powershell.history` | every `*_history.txt` in a `PSReadLine` folder | one per command, **no timestamp** |
| `windows.scheduled_tasks` | `System32\Tasks` XML and the registry `TaskCache` | one per task, timed at registration |

The readers (`recyclebin::read_i_file`, `recyclebin::read_info2`, `psreadline::HistoryReader`,
`tasks::parse_task_xml`, `tasks::read_task_cache`, `tasks::join`) work without the pipeline.

## Anomalies

Facts, not verdicts.

| Field | Name | Meaning |
|---|---|---|
| `recyclebin.anomalies` | `content_missing` | no `$R` / `Dc` content (normal in triage collections) |
| | `orphan_content` | content with no `$I` |
| | `removed_from_bin` | `INFO2` entry restored or removed |
| `powershell.anomalies` | `truncated` | command longer than 64 KiB, cut |
| | `invalid_encoding` | bytes replaced |
| `task.anomalies` | `missing_file` | in `TaskCache`, no task file |
| | `unregistered_file` | task file, not in `TaskCache` |
| | `missing_sd` | `Tree` key without `SD`: hidden from Windows tools |
| | `index_zero` | `Tree` key with `Index` 0 |
| | `orphan_tree_key`, `orphan_task_key` | `Tree` and `Tasks` do not point at each other |
| | `action_mismatch` | file and registry would run different things |
| | `stale_tree_key` | `missing_file`, `index_zero` and `orphan_tree_key` at once, with the `SD` in place: reported under this one name |
| | `file_hash_mismatch` | SHA-256 of the file (without its BOM) is not `TaskCache`'s `Hash` |

**Windows leaves some of these itself.** Every Windows 10 / Server host tested had 20 to 28 stock
`Tree` keys under `\Microsoft\Windows` with no task left behind them: they are `stale_tree_key`.
The same key without its `SD` keeps each of its anomalies. One upgraded host also had 7
`unregistered_file` leftovers and 6 `index_zero` + `orphan_tree_key` tasks that do not fit the stale
pattern (4 of them still have a file). `missing_sd`, `action_mismatch` and `file_hash_mismatch` did not
appear on any of them.

Only the installation's own `C:\Windows\System32\Tasks` is compared with `TaskCache`. Other task
folders (`SysWOW64\Tasks`, `Windows.old`, a collection's own layout) are reported without
comparison. When one of the two sources is missing, the run says which checks were skipped; with
neither there is nothing to check.

`$I` records give the deleted file's length (`file.size`); `INFO2` only records the space it took
on disk (`recyclebin.size_on_disk`).

## Where it looks

The Windows volume must be presented as `C:`, as the registry reader expects. When the source has
`C:\Windows`, only the standard places are read, including `Windows.old`: a history, `$I` file or
task copied into some other folder is not found. Any other source is taken for a collection with
its own layout: it is searched by name when the standard places hold nothing. If it holds exactly
one `System32\Tasks` (not counting `Windows.old`), that one is compared with the registry; make
sure both come from the same machine. With several, none is compared. A run with an artifact catalog also searches as the catalog
says. Of two Windows installations on one volume, only `C:\Windows` is compared with a registry.

## Not covered

Deleted files' content, unallocated space, legacy `.job` tasks (each is an error), the `TaskCache`
`Triggers` value, PowerShell transcripts and script block logs, a moved `HistorySavePath`.

## Limits

`$I` 128 KiB, `INFO2` 16 MiB, history 256 MiB (64 KiB per command), task file 1 MiB and 64 XML
levels, 100,000 tasks, 1,000,000 files per
search or bin folder.

## Testing

`scripts/ci.sh` is the gate. Fixtures are synthetic. Fuzz targets are in `fuzz/`
(`cargo +nightly fuzz run <target>`).

## License

MIT
