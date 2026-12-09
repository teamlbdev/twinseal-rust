#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build --release --bin gen-keys >/dev/null
exec "$ROOT/target/release/gen-keys" "$@"
