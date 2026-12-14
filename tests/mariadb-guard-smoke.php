<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

use Doctrine\DBAL\DriverManager;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Security\LegacyGuard;
use LibreCode\SuiteCrmOidc\Storage\{Registry,Schema};
use Symfony\Component\Yaml\Yaml;

require __DIR__.'/../vendor/autoload.php';
// This script accepts no host, database or user override. It is for the
// disposable, isolated container created by run-mariadb-guard-smoke.sh only.
$password=getenv('OIDC_FIXTURE_PASSWORD');
if(!is_string($password)||!preg_match('/^[a-f0-9]{48}$/D',$password))throw new RuntimeException('Missing disposable fixture credential');
$db=DriverManager::getConnection(['driver'=>'pdo_mysql','host'=>'guard-db','dbname'=>'fixture_oidc','user'=>'fixture','password'=>$password,'charset'=>'utf8']);
function check(bool $condition,string $message): void {if(!$condition)throw new RuntimeException($message);}
check($db->fetchOne('SELECT DATABASE()')==='fixture_oidc','Wrong test database');
check((int)$db->fetchOne("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()")===0,'Fixture not empty');
(new Schema($db))->install();
$db->executeStatement('CREATE TABLE users (id CHAR(36) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci PRIMARY KEY,status VARCHAR(20),deleted INT,portal_only INT,is_group INT)');
$db->insert('users',['id'=>'native-id','status'=>'Active','deleted'=>0,'portal_only'=>0,'is_group'=>0]);
$collation=$db->fetchOne("SELECT COLLATION_NAME FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='lc_oidc_sessions' AND column_name='user_id'");
check($collation==='utf8mb3_unicode_ci','Fixture must have incompatible collations');
try{
    $db->fetchAllAssociative('SELECT s.user_id FROM lc_oidc_sessions s LEFT JOIN users u ON u.id=s.user_id');
    throw new RuntimeException('Original join unexpectedly succeeded');
}catch(\Doctrine\DBAL\Exception\DriverException $e){
    check(str_contains($e->getMessage(),'1267'),'Original join failed for unrelated reason');
}
$dir=sys_get_temp_dir().'/oidc-db-fixture-'.bin2hex(random_bytes(8));mkdir($dir,0700);
try{
    file_put_contents($dir.'/secret','synthetic-only');chmod($dir.'/secret',0600);
    file_put_contents($dir.'/config.yaml',Yaml::dump([
        'enabled'=>true,'base_url'=>'https://rp.example.test','trusted_origins'=>['https://idp.example.test'],
        'providers'=>['idp'=>['issuer'=>'https://idp.example.test','label'=>'Fixture','client_id'=>'fixture-client','client_secret_file'=>$dir.'/secret']]
    ]));chmod($dir.'/config.yaml',0600);
    $settings=new Settings($dir.'/config.yaml');
    check($settings->enabled&&$settings->error===null,'Fixture settings invalid');
    $registry=new Registry($db,$settings);$p=$settings->providers['idp'];
    $registry->bind($p,'subject','native-id');
    $registry->create($p,['subject'=>'subject','sid'=>'test-sid','issued_at'=>time(),'id_token'=>null,'access_token'=>null],'native-id','session-a');
    $legacy=new class($db){
        public function __construct(private \Doctrine\DBAL\Connection $db){}
        public function query(string $sql,...$args){return $this->db->executeQuery($sql);}
        public function fetchByAssoc($result,bool $encode=false){return $result->fetchAssociative();}
    };
    $guard=new LegacyGuard();
    check($guard->allows($legacy,$settings,Registry::sessionKey('native-unrelated')),'Native session denied');
    check($guard->allows($legacy,$settings,Registry::sessionKey('session-a')),'Valid federated session denied');
    $db->update('users',['status'=>'Inactive'],['id'=>'native-id']);
    check(!$guard->allows($legacy,$settings,Registry::sessionKey('session-a')),'Inactive user accepted');
    $db->update('users',['status'=>'Active'],['id'=>'native-id']);
    try{
        $registry->disable($p,'subject','NATIVE-ID');
        throw new RuntimeException('Case-insensitive native account accepted');
    }catch(\LibreCode\SuiteCrmOidc\Protocol\Denied $e){
        check($e->reason==='identity_mismatch','Unexpected disablement denial');
    }
    check($guard->allows($legacy,$settings,Registry::sessionKey('session-a')),'Denied disablement revoked session');
    check($registry->disable($p,'subject','native-id')===1,'Verified disablement failed');
    check(!$guard->allows($legacy,$settings,Registry::sessionKey('session-a')),'Revoked session accepted');
    check($registry->disable($p,'subject','native-id')===0,'Repeated disablement not idempotent');
    echo "MARIADB_MIXED_COLLATION_REGRESSION_OK\n";
}finally{
    unlink($dir.'/config.yaml');unlink($dir.'/secret');rmdir($dir);
}
