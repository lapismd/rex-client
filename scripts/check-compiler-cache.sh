#!/bin/sh
set -eu

root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)
probe=$(mktemp -d /tmp/rex-sccache.XXXXXX)
export SCCACHE_DIR="$probe/cache" SCCACHE_SERVER_UDS="$probe/sccache.sock"
export CARGO_TARGET_DIR="$probe/target" RUSTC_WRAPPER=sccache CARGO_INCREMENTAL=0
export RUSTUP_TOOLCHAIN="$(rustup show active-toolchain | cut -d ' ' -f 1)"
trap 'sccache --stop-server >/dev/null 2>&1 || true; rm -rf "$probe"' EXIT

mkdir "$probe/source"
cp "$root/Cargo.toml" "$root/Cargo.lock" "$probe/source/"
cp -R "$root/crates" "$probe/source/"
cd "$probe/source"
cargo build --locked --workspace
sccache --show-stats --stats-format json > "$probe/cold.json"
cargo clean --target-dir "$CARGO_TARGET_DIR"
cargo build --locked --workspace
sccache --show-stats --stats-format json > "$probe/warm.json"
printf '\npub fn rex_client_cache_probe() -> u64 { 43 }\n' >> crates/rex-client/src/lib.rs
cargo build --locked --workspace
sccache --show-stats --stats-format json > "$probe/changed.json"

node --input-type=module - "$probe" <<'JS'
import assert from "node:assert/strict";
import fs from "node:fs";
const read = name => JSON.parse(fs.readFileSync(`${process.argv[2]}/${name}.json`, "utf8")).stats;
const [cold, warm, changed] = ["cold", "warm", "changed"].map(read);
const hits = stats => stats.cache_hits.counts.Rust ?? 0;
const misses = stats => stats.cache_misses.counts.Rust ?? 0;
assert.ok(misses(cold) > 0, "cold build must compile");
assert.ok(hits(warm) > hits(cold), "clean rebuild must hit the cache");
assert.ok(misses(changed) > misses(warm), "source edit must invalidate the cache entry");
assert.equal(changed.compile_fails, warm.compile_fails, "source edit must add no compiler failures");
console.log(JSON.stringify({coldMisses: misses(cold), warmHits: hits(warm), changedMisses: misses(changed) - misses(warm)}));
JS
