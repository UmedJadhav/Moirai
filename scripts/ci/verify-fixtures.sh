#!/usr/bin/env bash
set -euo pipefail

repository_root="$(git rev-parse --show-toplevel)"
cd "$repository_root"

fixture_directory="crates/durable-store/tests/fixtures"
for fixture_directory in \
    crates/durable-store/tests/fixtures \
    crates/backup/tests/fixtures \
    crates/server/tests/fixtures; do
    (
        cd "$fixture_directory"
        shasum -a 256 --check SHA256SUMS
    )
done

cargo test --locked -p moirai-durable-store --test format_compatibility
cargo test --locked -p moirai-backup --test format_compatibility
cargo test --locked -p moirai-network --test protocol supported_protocol_fixtures_round_trip_deterministically -- --exact
cargo test --locked -p moirai-server --test configuration_compatibility
