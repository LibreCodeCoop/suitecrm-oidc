#!/bin/sh
# Disposable upstream checkout, isolated database and synthetic users only.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
core=$(CDPATH= cd -- "$1" && pwd)
test "$(git -C "$core" rev-parse HEAD)" = 6c7ce002a8f9b594eb80021d273af0aee72af54a
test ! -e "$core/.env.local"
test ! -e "$core/public/legacy/config.php"
image=suitecrm-oidc-test-php:8.4
suffix=$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n')
net=lc-oidc-jit-$suffix
db=$net-db
pw=$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')
cleanup() { docker rm -f "$db" >/dev/null 2>&1 || :; docker network rm "$net" >/dev/null 2>&1 || :; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
docker network create --internal "$net" >/dev/null
docker run -d --name "$db" --network "$net" --network-alias fixture-db --tmpfs /var/lib/mysql:rw,size=768m -e MARIADB_DATABASE=fixture_oidc -e MARIADB_USER=fixture -e MARIADB_PASSWORD="$pw" -e MARIADB_ROOT_PASSWORD="$pw" mariadb:11.8.9 --innodb-buffer-pool-size=64M >/dev/null
i=0
until docker exec "$db" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; do
    i=$((i+1)); test "$i" -lt 60; sleep 1
done
cp "$root/tests/native-jit-smoke.php" "$core/native-jit-smoke.php"
cat > "$core/extensions/LibreCodeOidc/config/zz-jit-fixture.php" <<'PHP'
<?php
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
return static function(ContainerConfigurator $c):void{
    $c->services()->alias('jit.fixture.legacy',App\Authentication\LegacyHandler\UserHandler::class)->public();
};
PHP
docker run --rm --network "$net" --user "$(id -u):$(id -g)" -e HOME=/tmp -e APP_ENV=prod -e APP_DEBUG=0 -e AUTH_TYPE=native -e FIXTURE_DB_PASSWORD="$pw" -v "$core:/workspace" -w /workspace --entrypoint sh "$image" -ec '
php bin/console cache:clear --env=prod --no-debug --no-warmup
php bin/console suitecrm:app:install --no-interaction --env=prod --no-debug -U fixture -P "$FIXTURE_DB_PASSWORD" -H fixture-db -N fixture_oidc -u fixture-admin -p "Only-for-disposable-lab-Aa1!" -S https://rp.example.test -d no -W true > /tmp/fixture-install.log 2>&1
php bin/console lc:oidc install --env=prod --no-debug
php native-jit-smoke.php
'
