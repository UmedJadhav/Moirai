#!/usr/bin/env bash
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
corpus_root="$repository_root/fuzz/corpus"
durable_fixtures="$repository_root/crates/durable-store/tests/fixtures"
backup_fixtures="$repository_root/crates/backup/tests/fixtures"

for target in wal_decode snapshot_decode store_state_decode identity_decode backup_manifest_decode query_parser protocol_frame transport_length engine_records; do
    mkdir -p "$corpus_root/$target"
done

tr -d '[:space:]' < "$durable_fixtures/wal-v1.hex" | xxd -r -p > "$corpus_root/wal_decode/wal-v1"
tr -d '[:space:]' < "$durable_fixtures/snapshot-v1.hex" | xxd -r -p > "$corpus_root/snapshot_decode/snapshot-v1"
tr -d '[:space:]' < "$durable_fixtures/store-state-v1.hex" | xxd -r -p > "$corpus_root/store_state_decode/store-state-v1"
cp "$backup_fixtures/backup-empty-v1/store.identity" "$corpus_root/identity_decode/store-identity-v1"
cp "$backup_fixtures/backup-empty-v1/manifest.json" "$corpus_root/backup_manifest_decode/manifest-v1"
cp "$backup_fixtures/manifest-malformed.json" "$corpus_root/backup_manifest_decode/manifest-malformed"
cp "$backup_fixtures/manifest-unknown-field.json" "$corpus_root/backup_manifest_decode/manifest-unknown-field"

printf '%s' 'SELECT * FROM users WHERE active = TRUE' > "$corpus_root/query_parser/select"
printf '%s' 'CREATE NODE person SET name = "Ada"' > "$corpus_root/query_parser/create-node"
printf '%s' '{"protocol_version":1,"authentication_token":"","request":{"kind":"health","request_id":"seed"}}' > "$corpus_root/protocol_frame/request-v1"
printf '%s' '{"protocol_version":2,"response":{"kind":"liveness","request_id":"seed","live":true,"lifecycle":"ready"}}' > "$corpus_root/protocol_frame/response-v2"
printf '\x00\x00\x04\x00\x00\x00\x04\x00' > "$corpus_root/transport_length/exact-bound"
printf '\xff\xff\xff\xff\x00\x00\x10\x00' > "$corpus_root/transport_length/oversized"
printf '\x00%s' '{"schema":{"columns":[]},"next_row_id":1,"indexes":[]}' > "$corpus_root/engine_records/relational-metadata"

for target in wal_decode snapshot_decode store_state_decode identity_decode backup_manifest_decode query_parser protocol_frame transport_length engine_records; do
    regression_root="$repository_root/fuzz/regressions/$target"
    if [[ -d "$regression_root" ]]; then
        while IFS= read -r -d '' regression; do
            cp "$regression" "$corpus_root/$target/"
        done < <(find "$regression_root" -maxdepth 1 -type f -print0)
    fi
done
