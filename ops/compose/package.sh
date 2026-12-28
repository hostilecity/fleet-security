#!/usr/bin/env bash
# Puts together the directory a server is installed from (FR-6.15, ADR 0049): what the release archive will hold.
#
#   ops/compose/package.sh DIRECTORY SERVER_IMAGE
#
# SERVER_IMAGE names the image by its digest: sha256:... as `docker build -q` prints it, or name@sha256:... from a registry.
# PostgreSQL's image is pulled here and written down by its digest, so what was checked is what runs. DIRECTORY must not
# exist yet. Nothing is published. Used by docs/operations/self-host.md and Deploy CI until releases are built.
set -euo pipefail

if [ $# -ne 2 ]; then echo "usage: package.sh DIRECTORY SERVER_IMAGE" >&2; exit 2; fi
directory="$1" server_image="$2" postgres=postgres:17
[ ! -e "$directory" ] || { echo "$directory is already there" >&2; exit 1; }
[[ "$server_image" =~ ^([a-z0-9][a-z0-9._:/-]*@)?sha256:[0-9a-f]{64}$ ]] || { echo "SERVER_IMAGE must be sha256:... or name@sha256:..." >&2; exit 1; }
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

docker pull -q "$postgres" > /dev/null
postgres_image="$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$postgres" | awk '/^postgres@sha256:/ && !found++')"
[ -n "$postgres_image" ] || { echo "Docker reports no digest for $postgres" >&2; exit 1; }

mkdir -p "$directory/release-keys"
cp "$repo"/ops/compose/{compose.yaml,fleet,fleet.env.example,setup-database.sql,check-database.sql} "$repo/ops/postgres/audit-guard.sql" "$directory/"
cp "$repo"/agent/release-keys/*.pub "$directory/release-keys/"
cat > "$directory/images.env" <<IMAGES
# What runs, each image by its digest, so it cannot change unnoticed. Written by package.sh.
FLEET_SERVER_IMAGE=$server_image
FLEET_POSTGRES_IMAGE=$postgres_image
IMAGES
echo "$directory is ready. As root: cd $directory && ./fleet init"
