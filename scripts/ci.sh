#!/usr/bin/env bash
# What CI runs, in one command. Keep this and .github/workflows/ci.yml in sync.
#   scripts/ci.sh          full gate
#   scripts/ci.sh --fast   skip cargo deny and docs
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

FAST=0
[[ "${1:-}" == "--fast" ]] && FAST=1

step() { printf '\n==> %s\n' "$*"; }

step "fmt";    cargo fmt --check          # never `cargo fmt --all` with path deps outside the repo
step "clippy"; cargo clippy --workspace --all-targets -- -D warnings
step "clippy (no default features)"
cargo clippy --workspace --all-targets --no-default-features -- -D warnings
step "test";   cargo test --workspace

if [[ $FAST -eq 0 ]]; then
  step "doc";  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
  if command -v cargo-deny >/dev/null; then
    step "deny"; cargo deny check
  else
    echo "cargo-deny not installed: cargo install --locked cargo-deny" >&2; exit 1
  fi
fi
printf '\nOK\n'
