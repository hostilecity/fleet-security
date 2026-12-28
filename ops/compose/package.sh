#!/usr/bin/env bash
# Puts together the directory a server is installed from (FR-6.15, ADR 0049): what the release archive will hold.
#
#   sudo bash ops/compose/package.sh DIRECTORY [SERVER_IMAGE]
#
# Without SERVER_IMAGE it builds the server's image from this checkout, with the user number that ops/compose/fleet asks
# for. SERVER_IMAGE names one that is built already, by its digest: sha256:... or name@sha256:... from a registry.
# PostgreSQL's image is pulled here and written down by its digest, so what was checked is what runs. DIRECTORY must not
# exist yet. Nothing is published. Used by docs/operations/self-host.md and Deploy CI until releases are built.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ]; then echo "usage: package.sh DIRECTORY [SERVER_IMAGE]" >&2; exit 2; fi
directory="$1" server_image="${2:-}" postgres=postgres:17
[ ! -e "$directory" ] || { echo "$directory is already there" >&2; exit 1; }
docker info > /dev/null || { echo "Docker does not answer. Run this as root, on a machine where Docker runs" >&2; exit 1; }
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ -z "$server_image" ]; then
  echo "Building the server's image. This takes a few minutes"
  app_uid="$(sed -n 's/^app_uid=//p' "$repo/ops/compose/fleet")"
  server_image="$(docker build -q --target app --build-arg APP_UID="$app_uid" --build-context api="$repo/docs/api" \
    --build-context trust="$repo/agent/trust" --build-context release-keys="$repo/agent/release-keys" "$repo/server")"
fi
[[ "$server_image" =~ ^([a-z0-9][a-z0-9._:/-]*@)?sha256:[0-9a-f]{64}$ ]] || { echo "SERVER_IMAGE must be sha256:... or name@sha256:..." >&2; exit 1; }

docker pull -q "$postgres" > /dev/null
postgres_image="$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$postgres" | awk '/^postgres@sha256:/ && !found++')"
[ -n "$postgres_image" ] || { echo "Docker reports no digest for $postgres" >&2; exit 1; }

mkdir -p "$directory/release-keys"
cp "$repo"/ops/compose/{compose.yaml,fleet,fleet.env.example,setup-database.sql,check-database.sql} "$repo"/ops/postgres/audit-guard{,-precheck}.sql "$directory/"
cp "$repo"/agent/release-keys/*.pub "$directory/release-keys/"
cat > "$directory/images.env" <<IMAGES
# What runs, each image by its digest, so it cannot change unnoticed. Written by package.sh.
FLEET_SERVER_IMAGE=$server_image
FLEET_POSTGRES_IMAGE=$postgres_image
IMAGES
echo "$directory is ready. As root: cd $directory && ./fleet init"
