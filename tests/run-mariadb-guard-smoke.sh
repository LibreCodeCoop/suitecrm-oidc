#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
image=suitecrm-oidc-test-php:8.4
suffix="$(openssl rand -hex 8)"
network="lc-oidc-guard-$suffix"
database="lc-oidc-db-$suffix"
password="$(openssl rand -hex 24)"
cleanup() {
    docker rm -f "$database" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
docker network create --internal "$network" >/dev/null
docker run -d --name "$database" --network "$network" --network-alias guard-db \
    --memory=640m --tmpfs /var/lib/mysql:rw,size=512m \
    -e MARIADB_RANDOM_ROOT_PASSWORD=yes -e MARIADB_DATABASE=fixture_oidc \
    -e MARIADB_USER=fixture -e MARIADB_PASSWORD="$password" \
    mariadb:11.8.9 --character-set-server=utf8mb3 --collation-server=utf8mb3_unicode_ci \
    --innodb-buffer-pool-size=64M --performance-schema=OFF >/dev/null
ready=no
for i in $(seq 1 45); do
    if docker exec "$database" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then ready=yes; break; fi
    sleep 2
done
test "$ready" = yes
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e OIDC_FIXTURE_PASSWORD="$password" -v "$PWD:/workspace:ro" \
    -w /workspace --entrypoint php "$image" tests/mariadb-guard-smoke.php
