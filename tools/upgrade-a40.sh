#!/usr/bin/env bash
# One-time a39 -> a40 cutover. Run from the existing Compose project.
set -euo pipefail
cd "$(dirname "$0")/.."
services=(web ingest-worker analysis-worker analysis-worker-b analysis-worker-c analysis-worker-d insight-worker)
sudo docker compose config --quiet
sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
  docker compose --progress=plain build \
    --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web
run_web() {
  sudo docker compose run --rm --no-deps -T web "$@"
}
if [[ "$(run_web version)" != 0.1.0a40 ]]; then
  echo "Expected the a40 image. Check the checkout before stopping services." >&2
  exit 1
fi
# Check schema and eligibility before the maintenance window.
run_web archive-legacy
sudo docker compose stop -t 120 "${services[@]}"
if ! run_web archive-legacy --confirm; then
  echo "Archive command failed. Services are stopped. Check the database and rerun this script." >&2
  exit 1
fi
sudo docker compose up -d --no-deps --no-build --force-recreate \
  --wait --wait-timeout 180 "${services[@]}"
sudo docker compose exec -T web deepsnout version
sudo docker compose ps
