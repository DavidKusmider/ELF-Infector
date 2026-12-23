#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export OBSERVATORY_PORT=0
project="observatory-test-$(date +%s)-$$"
compose() { docker compose --env-file .env.example -f compose.yaml -p "$project" "$@"; }
compose config -q
trap 'compose down' EXIT
compose up --build --wait --wait-timeout 90
endpoint=$(compose port web 8080)
python3 tests/deploy.py "${endpoint##*:}"
