#!/bin/sh
set -eu
exec sh "$(dirname "$(realpath "$0")")/../interop/run.sh" "$1" bench
