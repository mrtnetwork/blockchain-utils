#!/usr/bin/env bash
set -euo pipefail

if (( $# < 1 || $# > 2 )) || [[ ${1:-} != /* ]]; then
  echo 'Supply an absolute temporary build directory for the Orchard WASM verifier' >&2
  exit 1
fi
build_dir="$1"
features=wasm,orchard-halo2
smoke=--smoke
marker='Verified generated Orchard WASM verification exports and guards'
smoke_script=verify-fixed.cjs
if (( $# == 2 )); then
  case "$2" in
    --historical)
      features+=,historical-create-check
      smoke=--smoke-historical
      marker='Verified generated historical Orchard WASM exports and guards'
      ;;
    --prove-two-action)
      features+=,historical-create-check
      smoke_script=prove-two-action.cjs
      marker='Verified generated Orchard two-Action proving and verification exports'
      ;;
    *)
      echo 'Invalid Orchard WASM verifier mode' >&2
      exit 1
      ;;
  esac
fi
source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

node_version="$(node --version)"
if [[ ! "$node_version" =~ ^v([1-9][0-9]*)\.[0-9]+\.[0-9]+$ ]] || (( BASH_REMATCH[1] < 18 )); then
  echo "Orchard WASM verification requires Node 18 or newer; found $node_version" >&2
  exit 1
fi

timeout_version="$(timeout --version)"
watchdog_status=0
(timeout --kill-after=0.2s 1s sh -c 'trap "" TERM; exec sleep 5') 2>/dev/null || watchdog_status=$?
if [[ "$watchdog_status" != 137 ]]; then
  echo "Orchard WASM verification requires timeout with working TERM-to-KILL escalation; found ${timeout_version%%$'\n'*}" >&2
  exit 1
fi

mkdir -p -- "$build_dir"
timeout --kill-after=15s 5m rustup toolchain install 1.79.0 --profile minimal --no-self-update
cli_rustc="$(rustup run 1.79.0 rustc --version)"
if [[ "$cli_rustc" != 'rustc 1.79.0 ('* ]]; then
  echo "Orchard WASM CLI installation requires Rust 1.79.0; found $cli_rustc" >&2
  exit 1
fi
# The official CLI lock includes time 0.3.34. Build it with the separate older toolchain.
CARGO_TARGET_DIR="$build_dir/cli-target" timeout --kill-after=15s 10m \
  cargo +1.79.0 install --registry crates-io --locked --version '=0.2.92' --bin wasm-bindgen \
  --root "$build_dir/cli" wasm-bindgen-cli
wasm_bindgen="$build_dir/cli/bin/wasm-bindgen"
cli_version="$("$wasm_bindgen" --version)"
if [[ "$cli_version" != 'wasm-bindgen 0.2.92' ]]; then
  echo 'Orchard WASM verification requires exactly wasm-bindgen 0.2.92' >&2
  exit 1
fi

timeout --kill-after=15s 5m rustup target add --toolchain stable wasm32-unknown-unknown
timeout --kill-after=15s 10m cargo +stable build --locked --release \
  --manifest-path "$source_dir/Cargo.toml" --target wasm32-unknown-unknown \
  --target-dir "$build_dir/target" --features "$features"
timeout --kill-after=5s 30s "$wasm_bindgen" --target nodejs --out-dir "$build_dir/glue" \
  "$build_dir/target/wasm32-unknown-unknown/release/orchard_wasm_verify.wasm"

timeout --kill-after=5s 30s node "$source_dir/$smoke_script" \
  "$build_dir/glue/orchard_wasm_verify.js" "$smoke" > "$build_dir/smoke.stdout"
if ! printf '%s\n' "$marker" \
  | cmp -s "$build_dir/smoke.stdout" -; then
  echo 'Orchard WASM generated export smoke marker mismatch' >&2
  exit 1
fi
