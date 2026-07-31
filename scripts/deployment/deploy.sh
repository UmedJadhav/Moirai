#!/usr/bin/env bash
set -euo pipefail

script_directory="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [[ "$#" -lt 4 ]]; then
    echo "usage: deploy.sh INSTALL_ROOT DEPLOYMENT_CONFIG RESULT_PATH BUNDLE [--dry-run]" >&2
    exit 2
fi

install_root="$1"
configuration="$2"
result_path="$3"
bundle="$4"
shift 4

exec python3 "$script_directory/deploy.py" \
    --install-root "$install_root" \
    --config "$configuration" \
    --result "$result_path" \
    deploy --bundle "$bundle" "$@"
