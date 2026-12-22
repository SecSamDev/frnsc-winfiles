# frnsc-winfiles Agent Guide

Implements the forensic-rs `ArtifactParserFactory` trait for Windows file artifacts.

## Review discipline

Apply the `forensic-rs-tool-review` skill (`.claude/skills/`) to every change.

## Modules

| Module | Holds |
|---|---|
| `recyclebin` | `$I` and `INFO2` |
| `psreadline` | PSReadLine history |
| `tasks` | task XML, `TaskCache`, their comparison |

Readers take bytes and do no I/O of their own; the parsers locate files.

## Testing

Synthetic fixtures only. Never commit evidence.
