#!/bin/zsh
set -e
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
cargo test --locked --offline --quiet
"$TARGET_DIR/release/rustftp" bench-suite --check-only
