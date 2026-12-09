#!/usr/bin/env bash
# Build and start the inert in-container mock target inside hecate-bas-lab.
set -euo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
target_dir="$repo_dir/deploy/bas/target"

docker build --pull=false -t hecate-bas-target:local "$target_dir"

if ! docker network inspect hecate-bas-lab >/dev/null 2>&1; then
  docker network create --internal hecate-bas-lab
fi
if [[ $(docker network inspect -f '{{.Internal}}' hecate-bas-lab) != true ]]; then
  echo 'Refusing existing hecate-bas-lab network without internal isolation.' >&2
  exit 1
fi

if docker container inspect hecate-bas-target >/dev/null 2>&1; then
  docker rm -f hecate-bas-target >/dev/null
fi

docker run -d \
  --name hecate-bas-target \
  --hostname hecate-bas-target \
  --network hecate-bas-lab \
  --read-only \
  --user 65534:65534 \
  --cap-drop ALL \
  --security-opt no-new-privileges=true \
  --pids-limit 64 \
  --memory 128m \
  --cpus 0.25 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
  --ulimit core=0:0 \
  --ulimit nofile=256:256 \
  --ulimit fsize=1048576:1048576 \
  --log-opt max-size=10m \
  --log-opt max-file=3 \
  --restart unless-stopped \
  hecate-bas-target:local >/dev/null

echo "hecate-bas-target started on internal network hecate-bas-lab"
