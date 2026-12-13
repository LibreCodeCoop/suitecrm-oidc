<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Config;
use LibreCode\SuiteCrmOidc\Protocol\{Denied,OidcClient,OriginPolicy};

final class Provider
{
    public readonly string $issuer, $discovery_url, $client_id, $client_secret, $auth_method, $signing_alg, $scopes, $label, $group_claim, $revision;
    public readonly array $origins, $required_groups;
    public readonly ?string $required_acr;
    public readonly ?int $max_age;
    public readonly ?array $provisioning;
    public readonly int $session_seconds;
    public readonly bool $rp_logout, $backchannel_logout, $revoke_tokens;

    public function __construct(public readonly string $slug, public readonly string $base_url, array $data, array $trusted)
    {
        if (!preg_match('/^[a-z][a-z0-9-]{0,63}$/D',$slug)) throw new Denied('invalid_slug');
        $this->issuer=self::string($data,'issuer',2048);
        if (parse_url($this->issuer,PHP_URL_QUERY)!==null) throw new Denied('invalid_issuer');
        $this->origins=array_values(array_unique([OriginPolicy::origin($this->issuer),...($data['origins']??[])]));
        foreach ($this->origins as $origin) {
            if (OriginPolicy::origin($origin)!==$origin || !in_array($origin,$trusted,true)) throw new Denied('untrusted_origin');
        }
        $this->discovery_url=OriginPolicy::requireAllowed($data['discovery_url']??rtrim($this->issuer,'/').'/.well-known/openid-configuration',$this->origins);
        $this->client_id=self::string($data,'client_id',255);
        $file=self::string($data,'client_secret_file',4096);
        $this->client_secret=Settings::readSecret($file);
        $this->label=self::string($data,'label',120);
        $this->auth_method=$data['auth_method']??'client_secret_basic';
        $this->signing_alg=$data['signing_alg']??'RS256';
        if (!in_array($this->auth_method,OidcClient::AUTH_METHODS,true)||!in_array($this->signing_alg,OidcClient::ALGORITHMS,true)) throw new Denied('unsupported_provider');
        $this->scopes=$data['scopes']??'openid profile email';
        $scopes=explode(' ',$this->scopes);
        if (strlen($this->scopes)>500||!in_array('openid',$scopes,true)||in_array('offline_access',$scopes,true)) throw new Denied('invalid_scopes');
        foreach($scopes as $scope) if(!preg_match('/^[\x21\x23-\x5b\x5d-\x7e]+$/D',$scope)) throw new Denied('invalid_scopes');
        $this->group_claim=$data['group_claim']??'groups';
        if(!preg_match('/^[A-Za-z][A-Za-z0-9_.:-]{0,99}$/D',$this->group_claim)) throw new Denied('invalid_group_claim');
        $this->required_groups=OidcClient::groups($data['required_groups']??[]);
        $rule=$data['provisioning']??null;
        if($rule!==null){
            if(!is_array($rule)||count($rule)!==4)throw new Denied('invalid_provisioning');
            $group=self::string($rule,'group',255);
            if(!in_array($group,$this->required_groups,true))throw new Denied('invalid_provisioning');
            foreach(['provisioner_id','role_id','security_group_id'] as $key){
                if(!preg_match('/^[A-Za-z0-9-]{1,36}$/D',self::string($rule,$key,36)))throw new Denied('invalid_provisioning');
            }
        }
        $this->provisioning=$rule;
        $this->required_acr=isset($data['required_acr'])?self::string($data,'required_acr',255):null;
        $this->max_age=$data['max_age']??null;
        $this->session_seconds=$data['session_seconds']??14400;
        if($this->session_seconds<300||$this->session_seconds>86400||($this->max_age!==null&&($this->max_age<0||$this->max_age>86400))) throw new Denied('invalid_lifetime');
        foreach(['rp_logout','backchannel_logout','revoke_tokens'] as $flag) {
            $v=$data[$flag]??false;
            if(!is_bool($v)) throw new Denied('invalid_flag');
            $this->$flag=$v;
        }
        $this->revision=hash('sha256',json_encode([$slug,$base_url,$data,hash('sha256',$this->client_secret)],JSON_THROW_ON_ERROR));
    }

    public static function string(array $data,string $key,int $max): string
    {
        $s=$data[$key]??null;
        if(!is_string($s)||$s===''||strlen($s)>$max||preg_match('/[\x00-\x1f\x7f]/',$s)) throw new Denied('invalid_configuration');
        return $s;
    }

    public function callback(): string {return $this->base_url.'/oidc/callback/'.$this->slug;}
}
