#!/bin/sh
# Only synthetic, isolated upstream source. Never point at a real CRM database.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
image=suitecrm-oidc-test-php:8.4
docker build -t "$image" -f "$root/tests/runtime/Dockerfile" "$root/tests/runtime"
git clone --quiet --depth 1 --branch v8.10.2 https://github.com/SuiteCRM/SuiteCRM-Core.git "$tmp/core"
test "$(git -C "$tmp/core" rev-parse HEAD)" = 6c7ce002a8f9b594eb80021d273af0aee72af54a
mkdir -p "$tmp/core/local-packages/suitecrm-oidc" "$tmp/core/extensions/LibreCodeOidc" "$tmp/core/var"
for p in composer.json src config install; do cp -R "$root/$p" "$tmp/core/local-packages/suitecrm-oidc/"; done
cp -R "$root/config" "$tmp/core/extensions/LibreCodeOidc/"
cp "$root/install/routes.yaml" "$tmp/core/config/routes/librecode_oidc.yaml"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e COMPOSER_HOME=/tmp/composer -v "$tmp/core:/workspace" -w /workspace --entrypoint sh "$image" -ec '
audit_snapshot() {
  target=$1
  for attempt in 1 2 3; do
    composer audit --locked --no-dev --format=json > "$target" || true
    if php -r '"'"'$d=json_decode(file_get_contents($argv[1]),true);exit(is_array($d)&&isset($d["advisories"])?0:1);'"'"' "$target"; then return 0; fi
    echo "Audit endpoint unavailable (attempt $attempt)" >&2
    sleep 2
  done
  echo "No valid Composer audit data" >&2
  return 1
}
audit_snapshot /workspace/oidc-baseline-audit.json
composer config platform.php 8.4.27
composer config --unset platform.ext-amqp
composer config --unset platform.ext-redis
composer config repositories.librecode-oidc '"'"'{"type":"path","url":"local-packages/suitecrm-oidc","options":{"symlink":false,"versions":{"librecodecoop/suitecrm-oidc":"dev-main"}}}'"'"'
php -r '"'"'$p=json_decode(file_get_contents("composer.json"),false,512,JSON_THROW_ON_ERROR);$p->require->{"librecodecoop/suitecrm-oidc"}="dev-main";file_put_contents("composer.json",json_encode($p,JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES).PHP_EOL);'"'"'
composer update librecodecoop/suitecrm-oidc lcobucci/clock lcobucci/jwt --with-dependencies --minimal-changes --no-dev --no-interaction --prefer-dist --no-progress --no-scripts --no-plugins
composer check-platform-reqs --no-dev
audit_snapshot /workspace/oidc-candidate-audit.json
php -r '"'"'function adv($f){$j=json_decode(file_get_contents($f),true,512,JSON_THROW_ON_ERROR);if(!isset($j["advisories"]))throw new RuntimeException("Missing audit data");$a=[];foreach($j["advisories"] as $pkg=>$items)foreach($items as $i)$a[$pkg.":".($i["advisoryId"]??$i["cve"])]=true;return $a;}$a=adv("oidc-baseline-audit.json");$b=adv("oidc-candidate-audit.json");echo "Baseline advisories ".count($a).", candidate ".count($b).PHP_EOL;if(array_diff_key($b,$a))throw new RuntimeException("New advisories");'"'"'
'
# Exercise the optional native logout bridge with the real Symfony container.
cp "$root/install/native-default.example.yaml" "$tmp/core/extensions/LibreCodeOidc/config/native-default.yaml"
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -e APP_ENV=prod -e APP_DEBUG=0 -e AUTH_TYPE=native \
    -e APP_SECRET=synthetic-test-secret -e DATABASE_URL=sqlite:////workspace/var/oidc-fixture.sqlite -e SITE_URL=https://rp.example.test \
    -v "$tmp/core:/workspace" -w /workspace --entrypoint sh "$image" -ec '
php bin/console cache:clear --env=prod --no-debug --no-warmup
php bin/console debug:container --parameter=auth.logout.after_logout_path --env=prod --no-debug | grep -F "./?native=1"
php bin/console debug:config security firewalls --env=prod --no-debug | grep -F "/?native=1"
php bin/console debug:router --env=prod --no-debug > /tmp/routes
test "$(grep -c lc_oidc_ /tmp/routes)" = 7
grep -F lc_oidc_mcp_approval /tmp/routes
grep lc_oidc_ /tmp/routes
php bin/console debug:firewall main --env=prod --no-debug > /tmp/firewall
test "$(grep -c "LibreCode\\\\SuiteCrmOidc\\\\Security\\\\OidcAuthenticator" /tmp/firewall)" = 2
grep AppJsonLoginAuthenticator /tmp/firewall
php bin/console debug:event-dispatcher kernel.request --env=prod --no-debug | grep -F DefaultLoginSubscriber
php bin/console debug:event-dispatcher --dispatcher=security.event_dispatcher.main "Symfony\Component\Security\Http\Event\LoginSuccessEvent" --env=prod --no-debug > /tmp/events
grep LoginSuccessEventListener /tmp/events
grep SessionSubscriber /tmp/events
php bin/console lc:oidc install --env=prod --no-debug
php bin/console lc:oidc install --env=prod --no-debug
php -r '"'"'$db=new PDO("sqlite:/workspace/var/oidc-fixture.sqlite");$n=$db->query("SELECT count(*) FROM sqlite_master WHERE type=\"table\" AND name LIKE \"lc_oidc_%\"")->fetchColumn();if($n!=5)exit(1);echo "CORE_SCHEMA_OK ".$n.PHP_EOL;'"'"'
'
# The optional direct-login bridge is not installed in SAML mode.
rm "$tmp/core/extensions/LibreCodeOidc/config/native-default.yaml"
# Recompile the same disposable core in the deployed authentication mode.
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -e APP_ENV=prod -e APP_DEBUG=0 -e AUTH_TYPE=saml \
    -e SAML_AUTO_CREATE=disabled -e APP_SECRET=synthetic-test-secret -e DATABASE_URL=sqlite:////workspace/var/oidc-fixture.sqlite -e SITE_URL=https://rp.example.test \
    -v "$tmp/core:/workspace" -w /workspace --entrypoint sh "$image" -ec '
php bin/console cache:clear --env=prod --no-debug --no-warmup
php bin/console debug:firewall main --env=prod --no-debug > /tmp/firewall
grep -F AppSamlAuthenticator /tmp/firewall
grep -F app.saml.authenticator /tmp/firewall
grep -F OidcAuthenticator /tmp/firewall
php bin/console debug:event-dispatcher kernel.request --env=prod --no-debug > /tmp/saml-request-listeners
if grep -F DefaultLoginSubscriber /tmp/saml-request-listeners; then exit 1; fi
php bin/console debug:router --env=prod --no-debug | grep lc_oidc_callback
php bin/console lc:oidc install --env=prod --no-debug
echo SAML_FIREWALL_COEXISTENCE_OK
'

# Install the real upstream CRM on disposable MariaDB and verify native JIT.
sh "$root/tests/run-native-jit-smoke.sh" "$tmp/core"
