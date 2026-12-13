<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;

use App\Authentication\LegacyHandler\UserHandler;
use Doctrine\DBAL\Connection;
use LibreCode\SuiteCrmOidc\Config\Provider;
use LibreCode\SuiteCrmOidc\Protocol\Denied;
use LibreCode\SuiteCrmOidc\Storage\Registry;

/** Opt-in JIT: the native bean API and binding share one legacy DB transaction. */
class NativeProvisioning
{
    public function __construct(
        private readonly UserHandler $legacy,
        private readonly Registry $registry,
        private readonly Connection $db,
    ) {}

    public static function profile(Provider $provider,array $claims): array
    {
        $rule=$provider->provisioning;
        $uid=$claims['subject']??null;
        $email=$claims['email']??null;
        if($rule===null||!in_array($rule['group'],$claims['groups']??[],true)
            ||!is_string($uid)||!preg_match('/^[a-z0-9][a-z0-9._-]{0,59}$/D',$uid)
            ||in_array($uid,['admin','root','system','anonymous'],true)
            ||($claims['email_verified']??false)!==true
            ||!is_string($email)||strlen($email)>100||!filter_var($email,FILTER_VALIDATE_EMAIL)){
            throw new Denied('provision_denied');
        }
        $name=is_string($claims['name']??null)?trim(strip_tags($claims['name'])):'';
        $name=preg_replace('/[\x00-\x1f\x7f]/u','',$name)??'';
        return [$uid,strtolower($email),mb_substr($name!==''?$name:$uid,0,100)];
    }

    public function create(Provider $provider,array $claims): void
    {
        [$uid,$email,$name]=self::profile($provider,$claims);
        $rule=$provider->provisioning;
        // Never use the native account creator under the SAML/LDAP fallback.
        if(($_ENV['AUTH_TYPE']??'native')!=='native')throw new Denied('provision_denied');
        $previousUser=$GLOBALS['current_user']??null;
        $previousRaw=$GLOBALS['RAW_REQUEST']??null;
        [$get,$post,$request]=[$_GET,$_POST,$_REQUEST];
        $connection=null;$lock=null;$transaction=false;
        try{
            // Native save reads superglobals (including password/profile fields).
            // No callback input is allowed to influence the legacy save.
            $_GET=$_POST=$_REQUEST=[];$GLOBALS['RAW_REQUEST']=[];
            $this->legacy->init();
            if(!$this->legacy->runLegacyEntryPoint())throw new Denied('provision_denied');
            $connection=\DBManagerFactory::getInstance()->getDatabase();
            if(!$connection instanceof \mysqli)throw new Denied('provision_database');
            $server='SELECT DATABASE() AS db, @@hostname AS host, @@port AS port';
            $native=$connection->execute_query($server)->fetch_assoc();
            $orm=$this->db->fetchAssociative($server);
            if($native!=$orm||empty($native['db']))throw new Denied('provision_database');
            $lock=hash('sha256','lc_oidc_provision:'.$native['db']);
            if((int)$connection->execute_query('SELECT GET_LOCK(?,0)',[$lock])->fetch_column()!==1){
                $lock=null;throw new Denied('provision_busy');
            }
            // Concurrent first logins must reuse the binding, never create twice.
            if($this->registry->findIdentity($provider,$uid)!==null)return;
            // Native User::save also writes cache_rebuild and, where present,
            // custom user storage. Reject unsafe storage before creating anything.
            $tables=['users','user_preferences','email_addresses','email_addr_bean_rel',
                'acl_roles_users','securitygroups_users','cache_rebuild','lc_oidc_identities','lc_oidc_audit'];
            $all=[...$tables,'users_cstm'];
            $placeholders=implode(',',array_fill(0,count($all),'?'));
            $rows=$connection->execute_query("SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ($placeholders)",$all)->fetch_all(MYSQLI_ASSOC);
            $engines=array_column($rows,'ENGINE','TABLE_NAME');
            if(array_diff($tables,array_keys($engines)))throw new Denied('provision_database');
            foreach($engines as $engine){
                if($engine!=='InnoDB')throw new Denied('provision_database');
            }
            if(!$connection->begin_transaction())throw new Denied('provision_database');
            $transaction=true;
            if($connection->execute_query('SELECT id FROM users WHERE LOWER(user_name)=? LIMIT 1',[$uid])->fetch_row()
                ||$connection->execute_query("SELECT r.bean_id FROM email_addr_bean_rel r JOIN email_addresses e ON e.id=r.email_address_id WHERE r.bean_module='Users' AND LOWER(e.email_address)=? LIMIT 1",[$email])->fetch_row()){
                throw new Denied('provision_collision');
            }
            $actor=\BeanFactory::getBean('Users',$rule['provisioner_id']);
            $role=\BeanFactory::getBean('ACLRoles',$rule['role_id']);
            $group=\BeanFactory::getBean('SecurityGroups',$rule['security_group_id']);
            if(!$actor||$actor->id!==$rule['provisioner_id']||$actor->deleted||!$actor->isAdmin()
                ||strtolower((string)$actor->status)!=='active'||$actor->is_group||$actor->portal_only
                ||!$role||$role->id!==$rule['role_id']||$role->deleted
                ||!$group||$group->id!==$rule['security_group_id']||$group->deleted){
                throw new Denied('provision_mapping_denied');
            }
            // Request-local native actor, never a session login or token.
            $GLOBALS['current_user']=$actor;
            require_once 'include/portability/User/CreateUser.php';
            $user=(new \CreateUser())->createExternalAuthUser($uid,[
                'first_name'=>$name,'last_name'=>'','receive_notifications'=>0,
            ]);
            if(!$user||empty($user->id)||$user->db->getDatabase()!==$connection
                ||!$user->load_relationship('aclroles')
                ||$user->aclroles->add($role->id)!==true
                ||!$user->load_relationship('SecurityGroups')
                ||$user->SecurityGroups->add($group->id)!==true){
                throw new Denied('provision_failed');
            }
            $id=$user->id;
            $user->emailAddress->addAddress($email,true);
            $user->emailAddress->saveEmail($id,'Users');
            $row=$connection->execute_query('SELECT id,user_name,status,deleted,is_admin,external_auth_only,is_group,portal_only,user_hash FROM users WHERE id=?',[$id])->fetch_assoc();
            $roles=$connection->execute_query('SELECT role_id FROM acl_roles_users WHERE user_id=? AND deleted=0',[$id])->fetch_all(MYSQLI_NUM);
            $groups=$connection->execute_query('SELECT securitygroup_id FROM securitygroups_users WHERE user_id=? AND deleted=0',[$id])->fetch_all(MYSQLI_NUM);
            $emails=$connection->execute_query("SELECT e.email_address FROM email_addr_bean_rel r JOIN email_addresses e ON e.id=r.email_address_id WHERE r.bean_module='Users' AND r.bean_id=? AND r.deleted=0 AND e.deleted=0 AND r.primary_address=1",[$id])->fetch_all(MYSQLI_NUM);
            if(!$row||$row['user_name']!==$uid||strtolower($row['status'])!=='active'
                ||(bool)$row['deleted']||(bool)$row['is_admin']||!(bool)$row['external_auth_only']
                ||(bool)$row['is_group']||(bool)$row['portal_only']||!empty($row['user_hash'])
                ||$roles!==[[$role->id]]||$groups!==[[$group->id]]||$emails!==[[$email]]){
                throw new Denied('provision_failed');
            }
            // These are the extension's own tables. Keep the same identity key
            // and audit format as Registry, on the native transaction connection.
            $connection->execute_query('INSERT INTO lc_oidc_identities (identity_key,provider,subject,user_id,enabled) VALUES (?,?,?,?,1)',[
                Registry::key($provider->issuer,$uid),$provider->slug,$uid,$id,
            ]);
            $connection->execute_query('INSERT INTO lc_oidc_audit (id,event,result,provider,user_id,created) VALUES (?,?,?,?,?,?)',[
                bin2hex(random_bytes(16)),'provision','success',$provider->slug,$id,time(),
            ]);
            if(!$connection->commit())throw new Denied('provision_database');
            $transaction=false;
        }finally{
            try{
                try{if($transaction)$connection->rollback();}
                finally{if($lock!==null)$connection->execute_query('SELECT RELEASE_LOCK(?)',[$lock])->free();}
            }finally{
                if($previousUser===null)unset($GLOBALS['current_user']);else $GLOBALS['current_user']=$previousUser;
                if($previousRaw===null)unset($GLOBALS['RAW_REQUEST']);else $GLOBALS['RAW_REQUEST']=$previousRaw;
                [$_GET,$_POST,$_REQUEST]=[$get,$post,$request];
                $this->legacy->close();
            }
        }
    }
}
