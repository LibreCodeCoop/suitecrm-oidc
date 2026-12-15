<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;

use Firebase\JWT\JWT;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Protocol\OriginPolicy;

/** Short-lived, audience-bound identity proof, never a CRM API token. */
final class McpApprovalProof
{
    public function __construct(private readonly Settings $settings, private readonly string $callback, private readonly string $seedFile){}

    public function enabled(): bool
    {
        return $this->settings->enabled && $this->callback!=='' && $this->seedFile!=='';
    }

    public static function validState(mixed $state): bool
    {
        return is_string($state) && preg_match('/^[A-Za-z0-9_-]{43}$/D',$state)===1;
    }

    public function destination(string $state,string $userId,bool $systemAdmin=false): string
    {
        if(!$this->enabled() || !self::validState($state)
            || !preg_match('/^[A-Za-z0-9-]{1,36}$/D',$userId)) {
            throw new \RuntimeException('Invalid MCP approval identity');
        }
        $origin=OriginPolicy::origin($this->settings->baseUrl);
        if(OriginPolicy::origin($this->callback)!==$origin
            || !preg_match('~^'.preg_quote($origin,'~').'/[a-z0-9-]+/callback$~D',$this->callback)) {
            throw new \RuntimeException('Invalid MCP approval callback');
        }
        $seed=base64_decode(Settings::readSecret($this->seedFile),true);
        if(!is_string($seed)||strlen($seed)!==SODIUM_CRYPTO_SIGN_SEEDBYTES)throw new \RuntimeException('Invalid MCP approval signing seed');
        $secret=sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($seed));
        $now=time();
        $code=JWT::encode([
            'iss'=>$origin,'aud'=>$this->callback,'sub'=>$userId,'iat'=>$now,'exp'=>$now+60,
            'state'=>$state,'purpose'=>'suitecrm-mcp-browser-approval-v1','system_admin'=>$systemAdmin,
        ],base64_encode($secret),'EdDSA');
        return $this->callback.'?'.http_build_query(['state'=>$state,'code'=>$code],'','&',PHP_QUERY_RFC3986);
    }
}
