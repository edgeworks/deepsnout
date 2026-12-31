#!/usr/bin/env bash
# Existing a40 deployment. Reuse its Compose settings and data volumes.
set -euo pipefail
cd "$(dirname "$0")/.."
sudo docker compose config --quiet
sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
  docker compose --progress=plain build \
    --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web
if [[ "$(sudo docker compose run --rm --no-deps -T web version)" != 0.1.0a41 ]]; then
  echo "Expected the a41 image. Check the checkout before updating services." >&2
  exit 1
fi
sudo docker compose up -d --no-deps --no-build --force-recreate \
  --wait --wait-timeout 180 -t 120 web ingest-worker analysis-worker \
  analysis-worker-b analysis-worker-c analysis-worker-d insight-worker
sudo docker compose exec -T web deepsnout version
sudo docker compose ps
