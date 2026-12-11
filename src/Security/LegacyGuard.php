<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;

use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Storage\Registry;

/**
 * Called by the supported legacy application logic-hook mechanism, before
 * SugarApplication starts its session. Legacy pages can bypass Symfony.
 */
final class LegacyGuard
{
    public function check($bean=null,$event=null,$arguments=null): void
    {
        if(PHP_SAPI==='cli')return;
        // Internal legacy bootstrap inside the Symfony front controller is
        // handled by SessionSubscriber. Only guard direct legacy scripts here.
        $script=str_replace('\\','/',(string)($_SERVER['SCRIPT_FILENAME']??''));
        if(!str_contains($script,'/public/legacy/'))return;
        $ids=[$_COOKIE[session_name()]??null,$_REQUEST['MSID']??null,session_id()?:null];
        $keys=[];
        foreach($ids as $id){
            if($id===null)continue;
            if(!is_string($id)||strlen($id)>256||!preg_match('/^[a-zA-Z0-9,-]+$/D',$id)){
                $this->deny();
            }
            $keys[Registry::sessionKey($id)]=true;
        }
        if(!$keys)return;
        try{
            $settings=new Settings((string)(getenv('SUITECRM_OIDC_CONFIG')?:($_ENV['SUITECRM_OIDC_CONFIG']??'')));
            $db=$GLOBALS['db'];
            foreach(array_keys($keys) as $key){
                if(!$this->allows($db,$settings,$key))$this->deny();
            }
        }catch(\Throwable){$this->deny();}
    }
    /** Native DBManager interface, including separate native-account lookup.
     * Comparing two independently installed tables' text columns in SQL can
     * fail even on a valid UUID (e.g. mixed MariaDB collations). No schema
     * alteration or backend-specific COLLATE expression is required.
     */
    public function allows(object $db,Settings $settings,string $key): bool
    {
        if(!preg_match('/^[a-f0-9]{64}$/D',$key))return false;
        try{
            $sql="SELECT s.provider,s.revision,s.revoked,s.expires,s.user_id,i.user_id AS binding_user_id,i.enabled AS binding_enabled,(SELECT COUNT(*) FROM lc_oidc_replays r WHERE r.provider=s.provider AND r.issued>=s.issued AND (r.identity_key IS NULL OR r.identity_key=s.identity_key) AND (r.sid_key IS NULL OR r.sid_key=s.sid_key)) AS logout_after FROM lc_oidc_sessions s LEFT JOIN lc_oidc_identities i ON i.identity_key=s.identity_key WHERE s.session_key='".$key."'";
            $result=$db->query($sql,false,'OIDC session check',true);
            if($result===false||$result===null)return false;
            $row=$db->fetchByAssoc($result,false);
            if(!$row)return true; // Unrelated native session.
            if(!Registry::validRow($settings,$row))return false;
            $id=$row['user_id'];
            if(!is_string($id)||!preg_match('/^[a-zA-Z0-9-]{1,36}$/D',$id)||$id!==$row['binding_user_id'])return false;
            $result=$db->query("SELECT id,status,deleted,portal_only,is_group FROM users WHERE id='".$id."'",false,'OIDC native account check',true);
            if($result===false||$result===null)return false;
            $user=$db->fetchByAssoc($result,false);
            return $user&&Registry::validRow($settings,$row)&&$user['id']===$id&&strtolower((string)$user['status'])==='active'&&!(bool)$user['deleted']&&!(bool)$user['portal_only']&&!(bool)$user['is_group'];
        }catch(\Throwable){return false;}
    }
    private function deny(): never
    {
        // No legacy action has run. Do not create a new native session or
        // expose the session identifier; the normal login URL remains usable.
        if(session_status()===PHP_SESSION_ACTIVE){
            $_SESSION=[];
            session_destroy();
        }
        http_response_code(401);
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        header('Content-Type: text/plain; charset=UTF-8');
        exit('Federated session expired or revoked. Sign in again.');
    }
}
