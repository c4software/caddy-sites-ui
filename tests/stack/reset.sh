#!/bin/sh
# Stops the stack and removes what it wrote (configuration, logs, tokens, sessions)
set -eu
cd "$(dirname "$0")"
docker compose down
docker run --rm -v "$PWD:/w" alpine rm -rf /w/run
echo "reset"
