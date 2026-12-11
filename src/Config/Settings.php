<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Config;
use LibreCode\SuiteCrmOidc\Protocol\{Denied,OriginPolicy};
use Symfony\Component\Yaml\Yaml;

/** Deployment-owned configuration; not writable by CRM users or the web process. */
final class Settings
{
    public readonly bool $enabled;
    public readonly string $baseUrl;
    public readonly array $providers;
    public readonly ?string $defaultProvider;
    private readonly ?string $key;
    public readonly ?string $error;
    public function __construct(string $path)
    {
        // A malformed deployment configuration disables federated login, not
        // the native recovery path. Never expose parser exception details.
        try{
            [$enabled,$base,$providers,$key,$defaultProvider]=self::load($path);
            $error=null;
        }catch(\Throwable $e){
            [$enabled,$base,$providers,$key,$defaultProvider]=[false,'',[],null,null];
            $error=$e instanceof Denied?$e->reason:'invalid_configuration';
        }
        $this->enabled=$enabled;$this->baseUrl=$base;$this->providers=$providers;$this->defaultProvider=$defaultProvider;$this->key=$key;$this->error=$error;
    }
    private static function load(string $path): array
    {
        if($path==='')return [false,'',[],null,null];
        $data=Yaml::parseFile(self::privateFile($path));
        if(!is_array($data)||!is_bool($data['enabled']??null)) throw new Denied('invalid_configuration');
        $base=rtrim(Provider::string($data,'base_url',2048),'/');
        OriginPolicy::origin($base);
        if(parse_url($base,PHP_URL_QUERY)!==null) throw new Denied('invalid_base_url');
        $trusted=$data['trusted_origins']??[];
        if(!is_array($trusted)||!array_is_list($trusted)) throw new Denied('invalid_origins');
        foreach($trusted as $origin) if(!is_string($origin)||OriginPolicy::origin($origin)!==$origin) throw new Denied('invalid_origins');
        $providers=[];
        $registrations=[];
        foreach($data['providers']??[] as $slug=>$config){
            $p=new Provider($slug,$base,$config,$trusted);
            $key=hash('sha256',json_encode([$p->issuer,$p->client_id],JSON_THROW_ON_ERROR));
            if(isset($registrations[$key])) throw new Denied('duplicate_registration');
            $registrations[$key]=true;$providers[$slug]=$p;
        }
        $key=isset($data['token_key_file'])?base64_decode(self::readSecret($data['token_key_file']),true):null;
        if($key!==null&&(!is_string($key)||strlen($key)!==SODIUM_CRYPTO_SECRETBOX_KEYBYTES)) throw new Denied('invalid_token_key');
        foreach($providers as $p) if(($p->rp_logout||$p->revoke_tokens)&&$key===null) throw new Denied('token_key_required');
        $defaultProvider=$data['default_provider']??null;
        if($defaultProvider!==null&&(!is_string($defaultProvider)||!isset($providers[$defaultProvider])))throw new Denied('invalid_default_provider');
        return [$data['enabled'],$base,$providers,$key,$defaultProvider];
    }
    private static function privateFile(string $path): string
    {
        if(!str_starts_with($path,'/')||!is_file($path)||is_link($path)||!is_readable($path)||filesize($path)>65536||((fileperms($path)&0027)!==0)) throw new Denied('invalid_private_file');
        return $path;
    }
    public static function readSecret(string $path): string
    {
        $s=rtrim(file_get_contents(self::privateFile($path)),"\r\n");
        if($s===''||strlen($s)>4096||preg_match('/[\x00-\x1f\x7f]/',$s)) throw new Denied('invalid_secret');
        return $s;
    }
    public function provider(string $slug): Provider
    {
        if(!$this->enabled||!isset($this->providers[$slug])) throw new Denied('provider_disabled');
        return $this->providers[$slug];
    }
    public function encrypt(?string $value): ?string
    {
        if($value===null)return null;
        if($this->key===null)throw new Denied('token_key_required');
        $nonce=random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return base64_encode($nonce.sodium_crypto_secretbox($value,$nonce,$this->key));
    }
    public function decrypt(?string $value): ?string
    {
        if($value===null)return null;
        if($this->key===null)throw new Denied('token_key_required');
        $raw=base64_decode($value,true);
        if($raw===false||strlen($raw)<SODIUM_CRYPTO_SECRETBOX_NONCEBYTES+SODIUM_CRYPTO_SECRETBOX_MACBYTES) throw new Denied('invalid_ciphertext');
        $plain=sodium_crypto_secretbox_open(substr($raw,SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),substr($raw,0,SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),$this->key);
        if($plain===false)throw new Denied('invalid_ciphertext');
        return $plain;
    }
}
