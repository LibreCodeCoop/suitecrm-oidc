<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;
use LibreCode\SuiteCrmOidc\Protocol\{Denied,OidcClient,OriginPolicy};
use LibreCode\SuiteCrmOidc\Tests\Fixtures\IdentityProvider;
use PHPUnit\Framework\Attributes\DataProvider;

final class ProtocolTest extends TestCase
{
    private function flow(array $flags=[],array $claims=[],array $profile=[],array $provider=[]): array
    {
        $settings=$this->settings($provider);
        $p=$settings->providers['idp'];[$db,$registry]=$this->registry($settings);
        $attempt=$registry->begin($p,'browser-a');
        $idp=new IdentityProvider();
        foreach($flags as $key=>$value)$idp->$key=$value;
        $idp->claimOverrides=$claims;$idp->profileOverrides=$profile;
        $client=new OidcClient($idp);
        $params=$idp->acceptAuthorization($client->authorizationUrl($p,$attempt));
        self::assertSame('S256',$params['code_challenge_method']);
        self::assertSame('code',$params['response_type']);
        self::assertSame($attempt['nonce'],$params['nonce']);
        self::assertSame($p->callback(),$params['redirect_uri']);
        self::assertArrayNotHasKey('client_secret',$params);
        self::assertArrayNotHasKey('code_verifier',$params);
        return [$p,$idp,$client,$attempt];
    }
    public function testRealSignatureAndPkceExchange(): void
    {
        [$p,$idp,$client,$attempt]=$this->flow([],[],[],['max_age'=>300,'required_acr'=>'urn:example:mfa']);
        $claims=$client->exchange($p,$attempt,'authorization-code',IdentityProvider::ISSUER);
        self::assertSame('test-subject',$claims['subject']);
        self::assertSame(['Accounting'],$claims['groups']);
        self::assertTrue($claims['email_verified']);
        self::assertNotNull($claims['id_token']);
        $url=$client->remoteLogout($p,$claims['id_token'],$claims['access_token']);
        self::assertTrue($idp->revoked);
        self::assertStringStartsWith(IdentityProvider::ISSUER.'/logout?',$url);
    }
    public static function rejectedTokens(): array
    {
        return [
            'signature'=>[['badSignature'=>true],[],[]],
            'issuer'=>[[],['iss'=>'https://other.example.test'],[]],
            'audience'=>[[],['aud'=>'wrong-client'],[]],
            'nonce'=>[[],['nonce'=>'incorrect'],[]],
            'expired'=>[[],['exp'=>1],[]],
            'access hash'=>[[],['at_hash'=>'wrong'],[]],
            'subject mismatch'=>[[],[],['sub'=>'other-subject']],
            'unapproved group'=>[[],[],['groups'=>['Denied']]],
        ];
    }
    #[DataProvider('rejectedTokens')]
    public function testRejectsUntrustedIdentity(array $flags,array $claims,array $profile): void
    {
        [$p,$idp,$client,$attempt]=$this->flow($flags,$claims,$profile);
        try{$client->exchange($p,$attempt,'authorization-code',IdentityProvider::ISSUER);}
        catch(\Throwable $e){self::assertNotEmpty($e->getMessage());return;}
        self::fail('Invalid identity accepted.');
    }
    public function testDiscoveryOriginPolicy(): void
    {
        $p=$this->settings()->providers['idp'];$idp=new IdentityProvider();$idp->metadata['token_endpoint']='https://untrusted.example.test/token';
        try{(new OidcClient($idp))->inspect($p);self::fail('Untrusted metadata accepted.');}
        catch(Denied $e){self::assertSame('untrusted_origin',$e->reason);}
        self::assertSame([['GET','/.well-known/openid-configuration']],$idp->requests);
    }
    public function testLogoutJwt(): void
    {
        $p=$this->settings()->providers['idp'];$idp=new IdentityProvider();$c=new OidcClient($idp);
        $claims=$c->logoutClaims($p,$idp->logoutJwt());
        self::assertSame('test-sid',$claims['sid']);
        $this->expectExceptionMessage('invalid_audience');$c->logoutClaims($p,$idp->logoutJwt(['aud'=>'wrong']));
    }
    public static function invalidUrls(): array
    {
        return [['http://idp.example.test'],['https://idp.example.test@evil.example.test'],['https://127.0.0.1'],['https://idp.example.test/#fragment'],['https://idp.example.test:444'],['https://idp.example.test\\@evil.example.test']];
    }
    #[DataProvider('invalidUrls')]
    public function testRejectsUnsafeOrigin(string $url): void
    {
        $this->expectException(Denied::class);OriginPolicy::requireAllowed($url,['https://idp.example.test']);
    }
}
