#!/usr/bin/env bash
set -euo pipefail
mounts=()
if [[ -n "${OPENSSL_ROOT_DIR:-}" ]]; then
    mounts+=(-v "$OPENSSL_ROOT_DIR:/openssl:ro")
fi
exec docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$PWD:/src" -w /src "${mounts[@]}" "${IMAGE:?}" bash "$@"
