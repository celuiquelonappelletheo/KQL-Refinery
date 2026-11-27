#!/bin/sh
set -eu
cd /opt/registre
# shellcheck disable=SC1091
. ./.env
export PYTHONPATH=/opt/registre
exec python3 -m sentinel_audit "$@"
