#!/bin/zsh
set -e
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
"$TARGET_DIR/release/rustftp" bench-suite --trials 3
