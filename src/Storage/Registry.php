<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Storage;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use LibreCode\SuiteCrmOidc\Config\{Provider,Settings};
use LibreCode\SuiteCrmOidc\Protocol\{Denied,OidcClient};

final class Registry
{
    public function __construct(private readonly Connection $db,private readonly Settings $settings){}
    public static function key(string $issuer,string $subject): string{return hash('sha256',json_encode([$issuer,$subject],JSON_THROW_ON_ERROR));}
    public static function sessionKey(string $sessionId): string{return hash('sha256',$sessionId);}
    public function audit(string $event,string $result,?string $provider=null,?string $user=null): void
    {
        $this->db->insert('lc_oidc_audit',['id'=>bin2hex(random_bytes(16)),'event'=>substr($event,0,48),'result'=>substr($result,0,48),'provider'=>$provider,'user_id'=>$user,'created'=>time()]);
    }
    public function begin(Provider $p,string $sessionId): array
    {
        $attempt=['state'=>bin2hex(random_bytes(32)),'nonce'=>bin2hex(random_bytes(32)),'code_verifier'=>bin2hex(random_bytes(48))];
        $this->db->transactional(function()use($p,$sessionId,$attempt){
            $this->db->delete('lc_oidc_attempts',['browser_key'=>self::sessionKey($sessionId)]);
            $this->db->insert('lc_oidc_attempts',['state_key'=>hash('sha256',$attempt['state']),'browser_key'=>self::sessionKey($sessionId),'provider'=>$p->slug,'revision'=>$p->revision,'expires'=>time()+300]);
        });
        return $attempt;
    }
    public function consume(Provider $p,string $sessionId,string $state,array $attempt): void
    {
        if(!preg_match('/^[a-f0-9]{64}$/D',$state)||!is_string($attempt['state']??null)||!hash_equals($attempt['state'],$state))throw new Denied('invalid_state');
        $count=$this->db->executeStatement('DELETE FROM lc_oidc_attempts WHERE state_key=? AND browser_key=? AND provider=? AND revision=? AND expires>?',[hash('sha256',$state),self::sessionKey($sessionId),$p->slug,$p->revision,time()]);
        if($count!==1)throw new Denied('invalid_state');
    }
    public function bind(Provider $p,string $subject,string $userId): void
    {
        $subject=OidcClient::subject($subject);
        if(!preg_match('/^[a-zA-Z0-9-]{1,36}$/D',$userId))throw new Denied('invalid_user_id');
        $this->db->transactional(function()use($p,$subject,$userId){
            $this->db->insert('lc_oidc_identities',['identity_key'=>self::key($p->issuer,$subject),'provider'=>$p->slug,'subject'=>$subject,'user_id'=>$userId,'enabled'=>1]);
            $this->audit('bind','success',$p->slug,$userId);
        });
    }
    public function findIdentity(Provider $p,string $subject): ?array
    {
        $r=$this->db->fetchAssociative('SELECT * FROM lc_oidc_identities WHERE identity_key=?',[self::key($p->issuer,OidcClient::subject($subject))]);
        if(!$r)return null;
        if(!$r['enabled']||$r['provider']!==$p->slug||$r['subject']!==$subject)throw new Denied('identity_denied');
        return $r;
    }
    public function identity(Provider $p,string $subject): array
    {
        return $this->findIdentity($p,$subject)??throw new Denied('identity_denied');
    }
    public function create(Provider $p,array $claims,string $userId,string $sessionId): void
    {
        $this->db->transactional(function()use($p,$claims,$userId,$sessionId){
            $identity=$this->identity($p,$claims['subject']);
            if($identity['user_id']!==$userId)throw new Denied('identity_changed');
            $key=self::sessionKey($sessionId);
            $this->db->insert('lc_oidc_sessions',['session_key'=>$key,'identity_key'=>$identity['identity_key'],'provider'=>$p->slug,'revision'=>$p->revision,'user_id'=>$userId,
                'sid_key'=>$claims['sid']===null?null:hash('sha256',$claims['sid']),'created'=>time(),'issued'=>$claims['issued_at'],'expires'=>time()+$p->session_seconds,'revoked'=>null,
                'id_token'=>$this->settings->encrypt($claims['id_token']),'access_token'=>$this->settings->encrypt($claims['access_token'])]);
            if(!$this->valid($this->session($sessionId)))throw new Denied('session_revoked');
            $this->audit('login','success',$p->slug,$userId);
        });
    }
    public function session(string $id): ?array
    {
        $r=$this->db->fetchAssociative('SELECT s.*, i.enabled AS binding_enabled, (SELECT COUNT(*) FROM lc_oidc_replays r WHERE r.provider=s.provider AND r.issued>=s.issued AND (r.identity_key IS NULL OR r.identity_key=s.identity_key) AND (r.sid_key IS NULL OR r.sid_key=s.sid_key)) AS logout_after FROM lc_oidc_sessions s LEFT JOIN lc_oidc_identities i ON s.identity_key=i.identity_key WHERE s.session_key=?',[self::sessionKey($id)]);
        return $r?:null;
    }
    public function valid(array $row): bool
    {
        return self::validRow($this->settings,$row);
    }
    public static function validRow(Settings $settings,array $row): bool
    {
        $p=$settings->providers[$row['provider']]??null;
        return $settings->enabled&&$p!==null&&$p->revision===$row['revision']&&$row['revoked']===null&&(int)$row['expires']>time()&&(bool)$row['binding_enabled']&&(int)$row['logout_after']===0;
    }
    public function revoke(string $sessionId): ?array
    {
        $row=$this->session($sessionId);
        if(!$row)return null;
        $this->db->executeStatement('UPDATE lc_oidc_sessions SET revoked=?,id_token=NULL,access_token=NULL WHERE session_key=? AND revoked IS NULL',[time(),self::sessionKey($sessionId)]);
        return $row;
    }
    public function disable(Provider $p,string $subject,string $expectedUserId): int
    {
        $subject=OidcClient::subject($subject);
        if(!preg_match('/^[a-zA-Z0-9-]{1,36}$/D',$expectedUserId))throw new Denied('invalid_user_id');
        $key=self::key($p->issuer,$subject);
        return $this->db->transactional(function()use($p,$key,$subject,$expectedUserId){
            $row=$this->db->fetchAssociative('SELECT * FROM lc_oidc_identities WHERE identity_key=?',[$key]);
            if(!$row||$row['provider']!==$p->slug||$row['subject']!==$subject||$row['user_id']!==$expectedUserId)throw new Denied('identity_mismatch');
            // Conditional update keeps the identity check at the write boundary.
            $where=['identity_key'=>$key,'provider'=>$p->slug,'subject'=>$subject,'user_id'=>$expectedUserId,'enabled'=>1];
            $n=$this->db->update('lc_oidc_identities',['enabled'=>0],$where);
            $current=$this->db->fetchAssociative('SELECT * FROM lc_oidc_identities WHERE identity_key=?',[$key]);
            if(!$current||$current['provider']!==$p->slug||$current['subject']!==$subject||$current['user_id']!==$expectedUserId||(bool)$current['enabled'])throw new Denied('identity_changed');
            $revoked=$this->db->executeStatement('UPDATE lc_oidc_sessions SET revoked=?,id_token=NULL,access_token=NULL WHERE identity_key=? AND provider=? AND user_id=? AND revoked IS NULL',[time(),$key,$p->slug,$expectedUserId]);
            if($n||$revoked)$this->audit('disable','success',$p->slug,$expectedUserId);
            return $n;
        });
    }
    public function backchannel(Provider $p,array $claims): int
    {
        // The primary key makes replay rejection atomic across workers.
        try{
            return $this->db->transactional(function()use($p,$claims){
                $key=hash('sha256',json_encode([$p->issuer,$p->client_id,$claims['jti']],JSON_THROW_ON_ERROR));
                if($claims['subject']===null&&$claims['sid']===null)throw new Denied('invalid_logout_token');
                $this->db->insert('lc_oidc_replays',[
                    'event_key'=>$key,'provider'=>$p->slug,
                    'identity_key'=>$claims['subject']===null?null:self::key($p->issuer,$claims['subject']),
                    'sid_key'=>$claims['sid']===null?null:hash('sha256',$claims['sid']),
                    'issued'=>$claims['issued_at'],'expires'=>time()+86400+600
                ]);
                $where='provider=? AND revoked IS NULL AND issued<=?';$args=[time(),$p->slug,$claims['issued_at']];
                if($claims['subject']!==null){$where.=' AND identity_key=?';$args[]=self::key($p->issuer,$claims['subject']);}
                if($claims['sid']!==null){$where.=' AND sid_key=?';$args[]=hash('sha256',$claims['sid']);}
                if($claims['subject']===null&&$claims['sid']===null)throw new Denied('invalid_logout_token');
                $n=$this->db->executeStatement('UPDATE lc_oidc_sessions SET revoked=?,id_token=NULL,access_token=NULL WHERE '.$where,$args);
                $this->audit('backchannel_logout','success',$p->slug);
                return $n;
            });
        }catch(UniqueConstraintViolationException){throw new Denied('logout_replay');}
    }
    public function prune(): void
    {
        $now=time();
        $this->db->executeStatement('DELETE FROM lc_oidc_attempts WHERE expires<=?',[$now]);
        $this->db->executeStatement('DELETE FROM lc_oidc_replays WHERE expires<=?',[$now]);
        $this->db->executeStatement('UPDATE lc_oidc_sessions SET id_token=NULL,access_token=NULL WHERE expires<=?',[$now]);
        $this->db->executeStatement('DELETE FROM lc_oidc_audit WHERE created<?',[$now-90*86400]);
        // Keep session tombstones until physical legacy sessions are removed.
    }
}
