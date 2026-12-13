<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;

use LibreCode\SuiteCrmOidc\Controller\OidcController;
use LibreCode\SuiteCrmOidc\Protocol\OidcClient;
use LibreCode\SuiteCrmOidc\Security\SessionSubscriber;
use LibreCode\SuiteCrmOidc\Tests\Fixtures\{IdentityProvider,NativeUser};
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\{Session,Storage\MockArraySessionStorage};
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Csrf\{CsrfToken,CsrfTokenManagerInterface};
use Symfony\Component\Yaml\Yaml;

final class OidcNavigationTest extends TestCase
{
    private function controller(bool $default=true,bool $enabled=true): array
    {
        $settings=$this->settings([],$enabled,$default?['default_provider'=>'idp']:[]);
        [, $registry]=$this->registry($settings);
        $idp=new IdentityProvider();
        $tokens=new TokenStorage();
        $security=$this->createMock(Security::class);
        $csrf=$this->createMock(CsrfTokenManagerInterface::class);
        $csrf->method('getToken')->with('lc_oidc_logout')->willReturn(new CsrfToken('lc_oidc_logout','fixture-csrf'));
        $limiter=new RateLimiterFactory(['id'=>'oidc','policy'=>'fixed_window','limit'=>60,'interval'=>'1 minute'],new InMemoryStorage());
        return [new OidcController($settings,new OidcClient($idp),$registry,$tokens,$security,$csrf,$limiter),$tokens,$idp,$security,$csrf];
    }

    private function request(string $path='/oidc',string $method='GET',array $data=[]): Request
    {
        $request=Request::create('https://rp.example.test'.$path,$method,$data);
        $request->setSession(new Session(new MockArraySessionStorage()));
        return $request;
    }

    public function testDefaultProviderSkipsChooserWithoutContactingIdp(): void
    {
        [$controller,$tokens,$idp]=$this->controller();
        $r=$controller->index($this->request());
        self::assertSame(302,$r->getStatusCode());
        self::assertSame('https://rp.example.test/oidc/login/idp',$r->headers->get('Location'));
        self::assertTrue($r->headers->hasCacheControlDirective('no-store'));
        self::assertSame([], $idp->requests);
    }

    public function testDefaultProviderFailureAndLoggedOutReturnToNativeRecovery(): void
    {
        [$controller,$tokens,$idp]=$this->controller();
        foreach([$controller->index($this->request('/oidc?failed=1')),$controller->loggedOut()] as $r){
            self::assertSame(302,$r->getStatusCode());
            self::assertSame('https://rp.example.test/?native=1',$r->headers->get('Location'));
        }
        self::assertSame([], $idp->requests);
    }

    public function testNativeLogoutBridgeDoesNotRestartFederation(): void
    {
        $bridge=Yaml::parseFile(dirname(__DIR__,2).'/install/native-default.example.yaml');
        self::assertSame('./?native=1',$bridge['parameters']['auth.logout.after_logout_path']);
        self::assertSame('/?native=1',$bridge['security']['firewalls']['main']['logout']['target']);
    }

    public function testAuthenticatedUsersGoToHomeButCanExplicitlySignOut(): void
    {
        [$controller,$tokens,$idp]=$this->controller();
        $tokens->setToken(new UsernamePasswordToken(new NativeUser(),'main',['ROLE_USER']));
        $request=$this->request();
        $request->getSession()->set(SessionSubscriber::MARKER,true);
        self::assertSame('https://rp.example.test/',$controller->index($request)->headers->get('Location'));
        $signOut=$this->request('/oidc?signout=1');
        $signOut->getSession()->set(SessionSubscriber::MARKER,true);
        $r=$controller->index($signOut);
        self::assertSame(200,$r->getStatusCode());
        self::assertStringContainsString('method="post"',$r->getContent());
        self::assertStringContainsString('action="https://rp.example.test/oidc/sign-out"',$r->getContent());
        self::assertStringContainsString('value="fixture-csrf"',$r->getContent());
        self::assertSame([], $idp->requests);
    }

    public function testExplicitSignOutWithoutFederatedSessionDoesNotStartLogin(): void
    {
        [$controller,$tokens,$idp]=$this->controller();
        self::assertSame('https://rp.example.test/?native=1',$controller->index($this->request('/oidc?signout=1'))->headers->get('Location'));
        $tokens->setToken(new UsernamePasswordToken(new NativeUser(),'main',['ROLE_USER']));
        self::assertSame('https://rp.example.test/?native=1',$controller->index($this->request('/oidc?signout=1'))->headers->get('Location'));
        self::assertSame([], $idp->requests);
    }

    public function testExplicitLogoutFallbackDoesNotRestartFederation(): void
    {
        [$controller,$tokens,$idp,$security,$csrf]=$this->controller();
        $request=$this->request('/oidc/sign-out','POST',['_token'=>'fixture-csrf']);
        $request->getSession()->set(SessionSubscriber::MARKER,true);
        $tokens->setToken(new UsernamePasswordToken(new NativeUser(),'main',['ROLE_USER']));
        $csrf->expects(self::once())->method('isTokenValid')->willReturn(true);
        $security->expects(self::once())->method('logout')->with(false)->willReturn(null);
        self::assertSame('https://rp.example.test/?native=1',$controller->signOut($request)->headers->get('Location'));
    }

    public function testDefaultProviderDiscoveryFailureReturnsToNative(): void
    {
        [$controller,$tokens,$idp]=$this->controller();
        $idp->metadata['issuer']='https://other.example.test';
        $r=$controller->begin($this->request('/oidc/login/idp'),'idp');
        self::assertSame(302,$r->getStatusCode());
        self::assertSame('https://rp.example.test/?native=1',$r->headers->get('Location'));
        self::assertSame(400,$controller->begin($this->request('/oidc/login/unknown'),'unknown')->getStatusCode());
    }

    public function testChooserRemainsForDeploymentsWithoutDefaultAndDisabledReturns404(): void
    {
        [$controller,$tokens,$idp]=$this->controller(false);
        $r=$controller->index($this->request('/oidc?failed=1'));
        self::assertSame(200,$r->getStatusCode());
        self::assertStringContainsString('Federated authentication failed',$r->getContent());
        self::assertStringContainsString('https://rp.example.test/oidc/login/idp',$r->getContent());
        self::assertSame('https://rp.example.test/oidc',$controller->loggedOut()->headers->get('Location'));
        [$disabled]=$this->controller(false,false);
        self::assertSame(404,$disabled->index($this->request())->getStatusCode());
    }
}
