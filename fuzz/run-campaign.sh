#!/usr/bin/env bash
set -euo pipefail

toolchain="${MOIRAI_FUZZ_TOOLCHAIN:-nightly-2025-02-20}"
seconds="${MOIRAI_FUZZ_SECONDS:-120}"
seed="${MOIRAI_FUZZ_SEED:-6840335614488843336}"

bash fuzz/seed-corpus.sh
printf 'libFuzzer seed: %s\n' "$seed"

run_target() {
    local target="$1"
    local maximum="$2"
    cargo "+$toolchain" fuzz run "$target" "fuzz/corpus/$target" -- \
        -seed="$seed" \
        -max_total_time="$seconds" \
        -max_len="$maximum" \
        -timeout=10
}

run_target wal_decode 1048576
run_target snapshot_decode 1048576
run_target store_state_decode 65536
run_target identity_decode 65536
run_target backup_manifest_decode 1048576
run_target query_parser 65536
run_target protocol_frame 65536
run_target transport_length 8
run_target engine_records 65536
