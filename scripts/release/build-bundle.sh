#!/usr/bin/env bash
set -euo pipefail

repository_root="$(git rev-parse --show-toplevel)"
cd "$repository_root"

for required_command in awk cargo find git gzip install jq rustc shasum tar; do
    if ! command -v "$required_command" >/dev/null 2>&1; then
        echo "required command is unavailable: $required_command" >&2
        exit 2
    fi
done

if ! cargo cyclonedx --version >/dev/null 2>&1; then
    echo "cargo-cyclonedx 0.5.9 is required" >&2
    exit 2
fi

cyclonedx_version="$(cargo cyclonedx --version | awk '{print $2}')"
if [[ "$cyclonedx_version" != "0.5.9" ]]; then
    echo "cargo-cyclonedx 0.5.9 is required; found $cyclonedx_version" >&2
    exit 2
fi

release_target="${RELEASE_TARGET:-x86_64-unknown-linux-gnu}"
if [[ "$release_target" != "x86_64-unknown-linux-gnu" ]]; then
    echo "unsupported release target: $release_target" >&2
    exit 2
fi
if [[ "$(uname -s)" != "Linux" ]]; then
    echo "release bundles must be built on Linux" >&2
    exit 2
fi

if [[ -n "$(git status --porcelain)" ]]; then
    echo "release bundles must be built from a clean worktree" >&2
    exit 2
fi

output_directory="${1:-dist}"
if [[ -e "$output_directory" ]] && [[ -n "$(find "$output_directory" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
    echo "output directory must be absent or empty: $output_directory" >&2
    exit 2
fi
mkdir -p "$output_directory"
output_directory="$(cd "$output_directory" && pwd)"

metadata="$(cargo metadata --locked --no-deps --format-version 1)"
workspace_versions="$(jq -r '[.workspace_members[] as $member | .packages[] | select(.id == $member) | .version] | unique[]' <<<"$metadata")"
workspace_version_count="$(printf '%s\n' "$workspace_versions" | awk 'NF { count += 1 } END { print count + 0 }')"
if [[ "$workspace_version_count" -ne 1 ]]; then
    echo "workspace packages must share one release version" >&2
    exit 2
fi
release_version="$workspace_versions"
if [[ -n "${EXPECTED_RELEASE_VERSION:-}" ]] && [[ "$release_version" != "$EXPECTED_RELEASE_VERSION" ]]; then
    echo "release version $release_version does not match expected version $EXPECTED_RELEASE_VERSION" >&2
    exit 2
fi

release_commit="$(git rev-parse --verify HEAD)"
source_date_epoch="${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}"
if [[ ! "$source_date_epoch" =~ ^[0-9]+$ ]]; then
    echo "SOURCE_DATE_EPOCH must be an integer" >&2
    exit 2
fi

export SOURCE_DATE_EPOCH="$source_date_epoch"
export TZ=UTC
export LC_ALL=C
export CARGO_INCREMENTAL=0

cargo build --locked --release --target "$release_target" \
    -p moirai-server --bin moirai-server \
    -p moirai-backup --bin moirai-admin

staging_directory="$(mktemp -d)"
trap 'rm -rf "$staging_directory"' EXIT
bundle_root="$staging_directory/moirai-$release_version-$release_target"
install -d -m 0755 "$bundle_root" "$bundle_root/bin"
install -m 0755 "target/$release_target/release/moirai-server" "$bundle_root/bin/moirai-server"
install -m 0755 "target/$release_target/release/moirai-admin" "$bundle_root/bin/moirai-admin"
install -d -m 0755 "$bundle_root/operations" "$bundle_root/operations/linux"
for operations_file in README.md backup_metrics.py custody.py moirai.service \
    moirai-backup-metrics.service moirai-backup-metrics.timer \
    prometheus.yml moirai-alerts.yml alertmanager.yml; do
    install -m 0644 "operations/linux/$operations_file" "$bundle_root/operations/linux/$operations_file"
done

archive_name="moirai-$release_version-$release_target.tar.gz"
tar --sort=name \
    --mtime="@$source_date_epoch" \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    -C "$staging_directory" \
    -cf - "moirai-$release_version-$release_target" \
    | gzip -n > "$output_directory/$archive_name"

sbom_work="$(mktemp -d)"
trap 'rm -rf "$staging_directory" "$sbom_work"' EXIT
git archive --format=tar HEAD | tar -xf - -C "$sbom_work"
CARGO_TARGET_DIR="$sbom_work/target" SOURCE_DATE_EPOCH="$source_date_epoch" cargo cyclonedx \
    --manifest-path "$sbom_work/Cargo.toml" \
    --format json \
    --spec-version 1.5 \
    --target "$release_target" \
    --all-features \
    --override-filename moirai-release.cdx
server_sbom_source="$sbom_work/crates/server/moirai-release.cdx.json"
admin_sbom_source="$sbom_work/crates/backup/moirai-release.cdx.json"
if [[ ! -s "$server_sbom_source" ]] || [[ ! -s "$admin_sbom_source" ]]; then
    echo "cargo-cyclonedx did not produce both expected SBOMs" >&2
    exit 2
fi
server_sbom_name="moirai-server-$release_version.cdx.json"
admin_sbom_name="moirai-admin-$release_version.cdx.json"
install -m 0644 "$server_sbom_source" "$output_directory/$server_sbom_name"
install -m 0644 "$admin_sbom_source" "$output_directory/$admin_sbom_name"

archive_sha256="$(shasum -a 256 "$output_directory/$archive_name" | awk '{print $1}')"
server_sbom_sha256="$(shasum -a 256 "$output_directory/$server_sbom_name" | awk '{print $1}')"
admin_sbom_sha256="$(shasum -a 256 "$output_directory/$admin_sbom_name" | awk '{print $1}')"

jq -n \
    --arg schema_version "1" \
    --arg version "$release_version" \
    --arg commit "$release_commit" \
    --arg target "$release_target" \
    --arg source_date_epoch "$source_date_epoch" \
    --arg rustc "$(rustc --version --verbose | tr '\n' ' ')" \
    --arg cargo "$(cargo --version)" \
    --arg cargo_cyclonedx "$(cargo cyclonedx --version)" \
    --arg archive "$archive_name" \
    --arg archive_sha256 "$archive_sha256" \
    --arg server_sbom "$server_sbom_name" \
    --arg server_sbom_sha256 "$server_sbom_sha256" \
    --arg admin_sbom "$admin_sbom_name" \
    --arg admin_sbom_sha256 "$admin_sbom_sha256" \
    '{
        schema_version: ($schema_version | tonumber),
        version: $version,
        commit: $commit,
        target: $target,
        source_date_epoch: ($source_date_epoch | tonumber),
        tools: {
            rustc: $rustc,
            cargo: $cargo,
            cargo_cyclonedx: $cargo_cyclonedx
        },
        subjects: [
            {name: $archive, sha256: $archive_sha256},
            {name: $server_sbom, sha256: $server_sbom_sha256},
            {name: $admin_sbom, sha256: $admin_sbom_sha256}
        ]
    }' > "$output_directory/BUILD-METADATA.json"

metadata_sha256="$(shasum -a 256 "$output_directory/BUILD-METADATA.json" | awk '{print $1}')"
(
    cd "$output_directory"
    printf '%s  %s\n' "$metadata_sha256" BUILD-METADATA.json
    printf '%s  %s\n' "$archive_sha256" "$archive_name"
    printf '%s  %s\n' "$admin_sbom_sha256" "$admin_sbom_name"
    printf '%s  %s\n' "$server_sbom_sha256" "$server_sbom_name"
) > "$output_directory/SHA256SUMS"

"$repository_root/scripts/release/verify-bundle.sh" "$output_directory"
