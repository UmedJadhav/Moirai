#!/usr/bin/env bash
set -euo pipefail

script_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(git -C "$script_directory/../.." rev-parse --show-toplevel)"
cd "$repository_root"

for required_command in awk basename find jq python3 shasum sort; do
    if ! command -v "$required_command" >/dev/null 2>&1; then
        echo "required command is unavailable: $required_command" >&2
        exit 2
    fi
done

bundle_directory="${1:-dist}"
if [[ ! -d "$bundle_directory" ]]; then
    echo "bundle directory does not exist: $bundle_directory" >&2
    exit 2
fi
bundle_directory="$(cd "$bundle_directory" && pwd)"

for required_file in SHA256SUMS BUILD-METADATA.json; do
    if [[ ! -f "$bundle_directory/$required_file" ]]; then
        echo "bundle is missing $required_file" >&2
        exit 2
    fi
done

if ! awk '
    NF != 2 || length($1) != 64 || $1 !~ /^[0-9a-f]+$/ || $2 !~ /^[A-Za-z0-9._+-]+$/ { exit 1 }
' "$bundle_directory/SHA256SUMS"; then
    echo "checksum manifest contains a malformed or unsafe entry" >&2
    exit 2
fi
checksum_entry_count="$(awk 'NF { count += 1 } END { print count + 0 }' "$bundle_directory/SHA256SUMS")"
top_level_file_count="$(find "$bundle_directory" -maxdepth 1 -type f -print | awk 'NF { count += 1 } END { print count + 0 }')"
if [[ "$checksum_entry_count" -ne 4 ]] || [[ "$top_level_file_count" -ne 5 ]]; then
    echo "bundle must contain exactly four checksummed subjects and the checksum manifest" >&2
    exit 2
fi

(
    cd "$bundle_directory"
    shasum -a 256 --check SHA256SUMS
)

archives="$(find "$bundle_directory" -maxdepth 1 -type f -name 'moirai-*-x86_64-unknown-linux-gnu.tar.gz' -print)"
sboms="$(find "$bundle_directory" -maxdepth 1 -type f -name 'moirai-*.cdx.json' -print)"
archive_count="$(printf '%s\n' "$archives" | awk 'NF { count += 1 } END { print count + 0 }')"
sbom_count="$(printf '%s\n' "$sboms" | awk 'NF { count += 1 } END { print count + 0 }')"
if [[ "$archive_count" -ne 1 ]] || [[ "$sbom_count" -ne 2 ]]; then
    echo "bundle must contain exactly one Linux archive and two SBOMs" >&2
    exit 2
fi

for subject_path in "$bundle_directory/BUILD-METADATA.json" "$archives"; do
    subject_name="$(basename "$subject_path")"
    if ! awk -v subject="$subject_name" '$2 == subject { found = 1 } END { exit !found }' "$bundle_directory/SHA256SUMS"; then
        echo "checksum manifest does not cover $subject_name" >&2
        exit 2
    fi
done
while IFS= read -r subject_path; do
    subject_name="$(basename "$subject_path")"
    if ! awk -v subject="$subject_name" '$2 == subject { found = 1 } END { exit !found }' "$bundle_directory/SHA256SUMS"; then
        echo "checksum manifest does not cover $subject_name" >&2
        exit 2
    fi
done <<< "$sboms"

metadata_file="$bundle_directory/BUILD-METADATA.json"
jq -e '
    .schema_version == 1 and
    (.version | type == "string" and length > 0) and
    (.commit | test("^[0-9a-f]{40}$")) and
    .target == "x86_64-unknown-linux-gnu" and
    (.source_date_epoch | type == "number") and
    (.tools.rustc | type == "string" and length > 0) and
    (.tools.cargo | type == "string" and length > 0) and
    (.tools.cargo_cyclonedx | test("0\\.5\\.9")) and
    (.subjects | length == 3) and
    (all(.subjects[]; (.name | test("^[A-Za-z0-9._+-]+$")) and (.sha256 | test("^[0-9a-f]{64}$"))))
' "$metadata_file" >/dev/null

while IFS=$'\t' read -r subject digest; do
    subject_path="$bundle_directory/$subject"
    if [[ ! -f "$subject_path" ]]; then
        echo "metadata subject is missing: $subject" >&2
        exit 2
    fi
    actual_digest="$(shasum -a 256 "$subject_path" | awk '{print $1}')"
    if [[ "$actual_digest" != "$digest" ]]; then
        echo "metadata digest mismatch: $subject" >&2
        exit 2
    fi
done < <(jq -r '.subjects[] | [.name, .sha256] | @tsv' "$metadata_file")

subject_name="$(basename "$archives")"
jq -e --arg subject "$subject_name" 'any(.subjects[]; .name == $subject)' "$metadata_file" >/dev/null
while IFS= read -r subject_path; do
    subject_name="$(basename "$subject_path")"
    jq -e --arg subject "$subject_name" 'any(.subjects[]; .name == $subject)' "$metadata_file" >/dev/null
done <<< "$sboms"

if [[ -n "${EXPECTED_GIT_COMMIT:-}" ]] && [[ "$(jq -r '.commit' "$metadata_file")" != "$EXPECTED_GIT_COMMIT" ]]; then
    echo "bundle commit does not match EXPECTED_GIT_COMMIT" >&2
    exit 2
fi

sbom_components=""
while IFS= read -r sbom_file; do
    jq -e '
        .bomFormat == "CycloneDX" and
        (.specVersion == "1.5") and
        (.metadata.component | type == "object") and
        (.components | type == "array" and length > 0) and
        (.dependencies | type == "array" and length > 0) and
        (all(.components[]; (.name | type == "string" and length > 0) and (.version | type == "string" and length > 0)))
    ' "$sbom_file" >/dev/null
    sbom_components="$sbom_components$(jq -r '.metadata.component.name' "$sbom_file")"$'\n'
done <<< "$sboms"
if [[ "$(printf '%s' "$sbom_components" | LC_ALL=C sort)" != $'moirai-backup\nmoirai-server' ]]; then
    echo "bundle SBOMs do not describe the server and administrative packages" >&2
    exit 2
fi

archive="$archives"
source_date_epoch="$(jq -r '.source_date_epoch' "$metadata_file")"
python3 "$script_directory/verify_archive.py" "$archive" "$source_date_epoch"

echo "release bundle verified: $bundle_directory"
