#!/bin/sh
set -eu
here=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
exec python3 "$here/bootstrap_dev.py" "$@"
