<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;

use Firebase\JWT\{JWT,Key};
use LibreCode\SuiteCrmOidc\Security\McpApprovalProof;

final class McpApprovalProofTest extends TestCase
{
    public function testProofIsBoundToExactSameOriginCallbackAndState(): void
    {
        $file=tempnam(sys_get_temp_dir(),'oidc-mcp-test-');
        chmod($file,0600);
        $seed=random_bytes(32);
        file_put_contents($file,base64_encode($seed));
        try {
            $state=str_repeat('a',43);
            $subject='aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa';
            $callback='https://rp.example.test/suitecrm-mcp-auth/callback';
            $proof=new McpApprovalProof($this->settings(),$callback,$file);
            $url=$proof->destination($state,$subject);
            self::assertStringStartsWith($callback.'?',$url);
            parse_str((string)parse_url($url,PHP_URL_QUERY),$query);
            $public=sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($seed));
            $claims=JWT::decode($query['code'],new Key(base64_encode($public),'EdDSA'));
            self::assertSame('https://rp.example.test',$claims->iss);
            self::assertSame($callback,$claims->aud);
            self::assertSame($subject,$claims->sub);
            self::assertSame($state,$claims->state);
            self::assertSame('suitecrm-mcp-browser-approval-v1',$claims->purpose);
            self::assertSame(60,$claims->exp-$claims->iat);
            self::assertFalse($claims->system_admin);
            parse_str((string)parse_url($proof->destination($state,$subject,true),PHP_URL_QUERY),$admin);
            self::assertTrue(JWT::decode($admin['code'],new Key(base64_encode($public),'EdDSA'))->system_admin);
            parse_str((string)parse_url($proof->destination($state,'1'),PHP_URL_QUERY),$native);
            self::assertSame('1',JWT::decode($native['code'],new Key(base64_encode($public),'EdDSA'))->sub);
            $this->expectException(\RuntimeException::class);
            (new McpApprovalProof($this->settings(),'https://other.example.test/suitecrm-mcp-auth/callback',$file))->destination($state,$subject);
        }finally{unlink($file);}
    }

    public function testDisabledOrMalformedStateCannotMintProof(): void
    {
        $proof=new McpApprovalProof($this->settings(),'','');
        self::assertFalse($proof->enabled());
        self::assertFalse(McpApprovalProof::validState(['bad']));
        self::assertFalse(McpApprovalProof::validState('short'));
        $this->expectException(\RuntimeException::class);
        $proof->destination(str_repeat('a',43),'aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa');
    }
}
