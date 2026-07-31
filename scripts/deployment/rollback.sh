#!/usr/bin/env bash
set -euo pipefail

script_directory="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [[ "$#" -lt 4 ]]; then
    echo "usage: rollback.sh INSTALL_ROOT DEPLOYMENT_CONFIG RESULT_PATH VERSION [--dry-run]" >&2
    exit 2
fi

install_root="$1"
configuration="$2"
result_path="$3"
version="$4"
shift 4

exec python3 "$script_directory/deploy.py" \
    --install-root "$install_root" \
    --config "$configuration" \
    --result "$result_path" \
    rollback --to-version "$version" "$@"
