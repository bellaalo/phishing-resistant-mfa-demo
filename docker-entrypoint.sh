#!/bin/sh
set -eu
data_path="${DATA_PATH:-/data/store.json}"
mkdir -p "$(dirname "$data_path")"
chown -R node:node "$(dirname "$data_path")"
exec su-exec node node dist/server.js
