#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if [[ ! -f .env ]]; then
  echo "error: .env is missing. Copy .env.example to .env and fill TWINSEAL_ALPHA and TWINSEAL_OMEGA." >&2
  echo "hint: ./scripts/gen-keys.sh > .env" >&2
  exit 1
fi
cargo build --release --bin decrypt >/dev/null
exec "$ROOT/target/release/decrypt" "$@"
