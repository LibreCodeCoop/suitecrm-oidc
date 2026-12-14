<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Storage\Registry;
use LibreCode\SuiteCrmOidc\Security\{NativeUsers,NativeProvisioning};
use LibreCode\SuiteCrmOidc\Protocol\Denied;

require __DIR__.'/vendor/autoload.php';
require __DIR__.'/config/bootstrap.php';
$_SERVER['REQUEST_METHOD']='GET';
$_SERVER['HTTP_HOST']=$_SERVER['SERVER_NAME']='rp.example.test';
$_SERVER['HTTPS']='on';
$_SERVER['SCRIPT_NAME']=$_SERVER['PHP_SELF']='/legacy/index.php';
function check(bool $ok,string $message):void{if(!$ok)throw new RuntimeException($message);}
(static function():void{
$kernel=new App\Kernel('prod',false);
$kernel->boot();
$c=$kernel->getContainer();
$db=$c->get('doctrine')->getConnection();
$em=$c->get('doctrine')->getManager();
check($db->fetchOne('SELECT DATABASE()')==='fixture_oidc','Not a disposable DB');
$actor=$db->fetchOne("SELECT id FROM users WHERE user_name='fixture-admin' AND is_admin=1");
check(is_string($actor)&&$actor!=='','Fixture admin missing');
$role='fixture-role';$group='fixture-group';
$db->insert('acl_roles',['id'=>$role,'name'=>'Fixture role','deleted'=>0]);
$db->insert('securitygroups',['id'=>$group,'name'=>'Fixture group','deleted'=>0]);
$secret=tempnam(sys_get_temp_dir(),'jit-secret-');chmod($secret,0600);file_put_contents($secret,'test-secret');
$config=tempnam(sys_get_temp_dir(),'jit-config-');chmod($config,0600);
file_put_contents($config,Symfony\Component\Yaml\Yaml::dump([
    'enabled'=>true,'base_url'=>'https://rp.example.test','trusted_origins'=>['https://idp.example.test'],
    'providers'=>['idp'=>['issuer'=>'https://idp.example.test','client_id'=>'test-client',
        'client_secret_file'=>$secret,'label'=>'Test','required_groups'=>['CRM'],
        'provisioning'=>['group'=>'CRM','provisioner_id'=>$actor,'role_id'=>$role,'security_group_id'=>$group]]],
]));
try{
    $settings=new Settings($config);
    $p=$settings->providers['idp'];
    $registry=new Registry($db,$settings);
    $legacy=$c->get('jit.fixture.legacy');
    $provision=new NativeProvisioning($legacy,$registry,$db);
    $claim=['subject'=>'jit-one','email'=>'jit-one@example.test','email_verified'=>true,'groups'=>['CRM'],'name'=>'Synthetic User'];
    $provision->create($p,$claim);
    $id=$registry->identity($p,'jit-one')['user_id'];
    check((new NativeUsers($em))->resolve($id)->getId()===$id,'Native ORM resolution failed');
    check((int)$db->fetchOne('SELECT COUNT(*) FROM acl_roles_users WHERE user_id=? AND role_id=? AND deleted=0',[$id,$role])===1,'Role missing');
    check((int)$db->fetchOne('SELECT COUNT(*) FROM securitygroups_users WHERE user_id=? AND securitygroup_id=? AND deleted=0',[$id,$group])===1,'Group missing');
    $provision->create($p,$claim);
    check($registry->identity($p,'jit-one')['user_id']===$id,'Repeat changed identity');
    check((int)$db->fetchOne("SELECT COUNT(*) FROM users WHERE user_name='jit-one'")===1,'Repeat created duplicate');
    foreach([
        array_replace($claim,['subject'=>'jit-other','groups'=>[]]),
        array_replace($claim,['subject'=>'jit-other','email_verified'=>false]),
        array_replace($claim,['subject'=>'jit-other']),
    ] as $bad){
        try{$provision->create($p,$bad);throw new RuntimeException('Unauthorized creation accepted');}
        catch(Denied $e){}
    }
    check($registry->findIdentity($p,'jit-other')===null,'Denied binding created');
    check((int)$db->fetchOne("SELECT COUNT(*) FROM users WHERE user_name='jit-other'")===0,'Denied user created');
    $registry->disable($p,'jit-one',$id);
    try{$provision->create($p,$claim);throw new RuntimeException('Disabled binding recreated');}catch(Denied $e){}
    check((int)$db->fetchOne("SELECT COUNT(*) FROM users WHERE user_name='jit-one'")===1,'Disabled user duplicated');
    // An existing custom-field table must be transactional, even if the
    // fixture has no custom field defaults. Refuse before saving a native user.
    $db->executeStatement('CREATE TABLE users_cstm (id_c CHAR(36) PRIMARY KEY) ENGINE=MyISAM');
    $custom=array_replace($claim,['subject'=>'jit-custom','email'=>'jit-custom@example.test']);
    try {
        try{$provision->create($p,$custom);throw new RuntimeException('Nontransactional custom storage accepted');}
        catch(Denied $e){check($e->reason==='provision_database','Wrong storage denial');}
        check($registry->findIdentity($p,'jit-custom')===null,'Unsafe binding created');
        check((int)$db->fetchOne("SELECT COUNT(*) FROM users WHERE user_name='jit-custom'")===0,'Unsafe native account created');
        $db->executeStatement('ALTER TABLE users_cstm ENGINE=InnoDB');
        $provision->create($p,$custom);
        check($registry->identity($p,'jit-custom')['enabled']==1,'Transactional custom storage rejected');
    } finally {
        $db->executeStatement('DROP TABLE users_cstm');
    }
    // Native user saves write cache_rebuild as well as account data.
    $db->executeStatement('ALTER TABLE cache_rebuild ENGINE=MyISAM');
    try {
        $unsafe=array_replace($claim,['subject'=>'jit-cache','email'=>'jit-cache@example.test']);
        try{$provision->create($p,$unsafe);throw new RuntimeException('Nontransactional native cache storage accepted');}
        catch(Denied $e){check($e->reason==='provision_database','Wrong cache storage denial');}
        check($registry->findIdentity($p,'jit-cache')===null,'Unsafe cache binding created');
        check((int)$db->fetchOne("SELECT COUNT(*) FROM users WHERE user_name='jit-cache'")===0,'Unsafe cache account created');
    } finally {
        $db->executeStatement('ALTER TABLE cache_rebuild ENGINE=InnoDB');
    }
    // Force failure after native creation and ACL assignment; all writes must roll back.
    $counts=[];
    foreach(['users','user_preferences','acl_roles_users','securitygroups_users','email_addresses','email_addr_bean_rel','cache_rebuild','lc_oidc_identities','lc_oidc_audit'] as $table){
        $counts[$table]=(int)$db->fetchOne('SELECT COUNT(*) FROM '.$table);
    }
    $db->executeStatement("CREATE TRIGGER jit_fail BEFORE INSERT ON lc_oidc_identities FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic rollback'");
    $rollback=array_replace($claim,['subject'=>'jit-rollback','email'=>'jit-rollback@example.test']);
    try{
        try{$provision->create($p,$rollback);throw new RuntimeException('Trigger failure not propagated');}
        catch(mysqli_sql_exception $e){check(str_contains($e->getMessage(),'synthetic rollback'),'Wrong failure');}
        check((int)$db->fetchOne("SELECT COUNT(*) FROM users WHERE user_name='jit-rollback'")===0,'User not rolled back');
        check((int)$db->fetchOne("SELECT COUNT(*) FROM email_addresses WHERE email_address='jit-rollback@example.test'")===0,'Email not rolled back');
        check($registry->findIdentity($p,'jit-rollback')===null,'Binding not rolled back');
        foreach($counts as $table=>$count){
            check((int)$db->fetchOne('SELECT COUNT(*) FROM '.$table)===$count,'Partial writes in '.$table);
        }
    }finally{$db->executeStatement('DROP TRIGGER jit_fail');}
    check(!isset($GLOBALS['current_user'])||($GLOBALS['current_user']->id??null)!==$actor,'Administrative actor leaked');
    echo "NATIVE_JIT_SMOKE_OK\n";
}finally{unlink($secret);unlink($config);}

})();
