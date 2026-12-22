# CLAUDE.md

frnsc-winfiles: forensic-rs parsers for Windows file artifacts (Recycle Bin, PowerShell history,
scheduled tasks). Input is hostile: bound every size and never panic on data paths.

## Read first

`FINDINGS.md`, `AGENTS.md`.

## Commands

```bash
scripts/ci.sh          # the gate
```

forensic-rs comes from `../forensic-rs` through the gitignored `.cargo/config.toml`.
