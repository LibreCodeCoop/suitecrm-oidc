<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;
use LibreCode\SuiteCrmOidc\Protocol\OidcClient;
use LibreCode\SuiteCrmOidc\Security\{NativeUsers,NativeProvisioning,OidcAuthenticator,SessionSubscriber};
use LibreCode\SuiteCrmOidc\Tests\Fixtures\{IdentityProvider,NativeUser,LegacyAuthentication};
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\{Session,Storage\MockArraySessionStorage};
use Symfony\Component\HttpKernel\{HttpKernelInterface,HttpKernel};
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Http\Authentication\AuthenticatorManager;
use Symfony\Component\Security\Http\Event\LogoutEvent;
use Symfony\Component\Security\Http\EventListener\SessionStrategyListener;
use Symfony\Component\Security\Http\Session\SessionAuthenticationStrategy;

final class SymfonyAuthenticationTest extends TestCase
{
    private function setupFlow(bool $localMfa=false,bool $bind=true,bool $jit=false,bool $disabled=false): array
    {
        if(!class_exists(\App\Module\Users\Entity\User::class,false))class_alias(NativeUser::class,\App\Module\Users\Entity\User::class);
        if(!class_exists(\App\Authentication\LegacyHandler\Authentication::class,false))class_alias(LegacyAuthentication::class,\App\Authentication\LegacyHandler\Authentication::class);
        $settings=$this->settings($jit?['provisioning'=>['group'=>'Accounting','provisioner_id'=>'actor','role_id'=>'role','security_group_id'=>'group']]:[]);$p=$settings->providers['idp'];[$db,$registry]=$this->registry($settings);
        if($bind)$registry->bind($p,'test-subject','native-id');
        if($disabled)$registry->disable($p,'test-subject','native-id');
        $users=new class($localMfa) extends NativeUsers {
            public function __construct(private readonly bool $mfa){}
            public function resolve(string $id): \App\Module\Users\Entity\User{return new NativeUser($this->mfa);}
        };
        $idp=new IdentityProvider();$protocol=new OidcClient($idp);$tokens=new TokenStorage();
        $provisioning=null;
        if($jit){
            $provisioning=$this->createMock(NativeProvisioning::class);
            $provisioning->expects($bind?$this->never():$this->once())->method('create')
                ->willReturnCallback(fn($provider,$claims)=>$registry->bind($provider,$claims['subject'],'native-id'));
        }
        $authenticator=new OidcAuthenticator($settings,$protocol,$registry,$users,$tokens,$provisioning);
        $legacy=new LegacyAuthentication();
        $subscriber=new SessionSubscriber($registry,$settings,$users,$tokens,$protocol,$authenticator,$legacy);
        $dispatcher=new EventDispatcher();
        $dispatcher->addSubscriber(new SessionStrategyListener(new SessionAuthenticationStrategy(SessionAuthenticationStrategy::MIGRATE)));
        $dispatcher->addSubscriber($subscriber);
        $manager=new AuthenticatorManager([$authenticator],$tokens,$dispatcher,'main');
        $session=new Session(new MockArraySessionStorage());$session->start();$original=$session->getId();
        $attempt=$registry->begin($p,$original);$session->set(OidcAuthenticator::ATTEMPT,$attempt);
        $idp->acceptAuthorization($protocol->authorizationUrl($p,$attempt));
        $request=Request::create('https://rp.example.test/oidc/callback/idp?'.http_build_query([
            'state'=>$attempt['state'],'code'=>'authorization-code','iss'=>IdentityProvider::ISSUER,
        ]),'GET',[],[$session->getName()=>$original]);
        $request->setSession($session);$request->attributes->set('_route','lc_oidc_callback');$request->attributes->set('slug','idp');
        return [$manager,$request,$session,$original,$registry,$tokens,$subscriber,$p,$legacy,$idp];
    }
    public function testActualSymfonyAuthenticatorManagerMigratesSessionAndRevocationDeniesRequest(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens,$subscriber,$p,$legacy]=$this->setupFlow();
        self::assertTrue($manager->supports($request));
        $response=$manager->authenticateRequest($request);
        self::assertSame('https://rp.example.test/',$response->headers->get('Location'));
        self::assertSame('native-id',$tokens->getToken()->getUser()->getId());
        self::assertNotSame($original,$session->getId());
        self::assertTrue($session->has(SessionSubscriber::MARKER));
        self::assertNull($registry->session($original));
        self::assertTrue($registry->valid($registry->session($session->getId())));
        $registry->backchannel($p,['jti'=>'logout-once','subject'=>'test-subject','sid'=>'test-sid','issued_at'=>time()]);
        $next=Request::create('https://rp.example.test/api/graphql','GET',[],[$session->getName()=>$session->getId()]);
        $next->setSession($session);
        $event=new RequestEvent($this->createMock(HttpKernelInterface::class),$next,HttpKernelInterface::MAIN_REQUEST);
        $subscriber->request($event);
        self::assertSame(401,$event->getResponse()->getStatusCode());
        self::assertNull($tokens->getToken());
        self::assertFalse($session->has(SessionSubscriber::MARKER));
        self::assertSame(1,$legacy->logouts);
    }
    public function testLocalLogoutRevokesOnlyLocalSession(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens,$subscriber,$p,$legacy,$idp]=$this->setupFlow();
        self::assertTrue($manager->supports($request));
        $manager->authenticateRequest($request);
        $logout=Request::create('https://rp.example.test/logout','POST');
        $logout->setSession($session);
        $event=new LogoutEvent($logout,$tokens->getToken());
        $subscriber->logout($event);
        $row=$registry->session($session->getId());
        self::assertFalse($registry->valid($row));
        self::assertNotNull($row['revoked']);
        self::assertNull($row['id_token']);
        self::assertFalse($idp->revoked);
        self::assertNull($event->getResponse());
    }
    public function testExplicitFederatedLogoutRevokesAndRedirectsToTrustedIdp(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens,$subscriber,$p,$legacy,$idp]=$this->setupFlow();
        self::assertTrue($manager->supports($request));
        $manager->authenticateRequest($request);
        $logout=Request::create('https://rp.example.test/oidc/sign-out','POST');
        $logout->setSession($session);
        $logout->attributes->set('_lc_oidc_federated_logout',true);
        $event=new LogoutEvent($logout,$tokens->getToken());
        $subscriber->logout($event);
        self::assertFalse($registry->valid($registry->session($session->getId())));
        self::assertTrue($idp->revoked);
        $location=$event->getResponse()->headers->get('Location');
        self::assertStringStartsWith(IdentityProvider::ISSUER.'/logout?',$location);
        parse_str(parse_url($location,PHP_URL_QUERY),$params);
        self::assertSame('https://rp.example.test/oidc/logged-out',$params['post_logout_redirect_uri']);
    }
    public function testUnboundAccountNeverAuthenticates(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens]=$this->setupFlow(false,false);
        self::assertTrue($manager->supports($request));
        self::assertStringEndsWith('/oidc?failed=1',$manager->authenticateRequest($request)->headers->get('Location'));
        self::assertNull($tokens->getToken());
        self::assertFalse($session->has(SessionSubscriber::MARKER));
    }
    public function testJitCallbackResolvesNewlyBoundAccount(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens,$subscriber,$p]=$this->setupFlow(false,false,true);
        self::assertTrue($manager->supports($request));
        self::assertSame('https://rp.example.test/',$manager->authenticateRequest($request)->headers->get('Location'));
        self::assertSame('native-id',$registry->identity($p,'test-subject')['user_id']);
        self::assertTrue($registry->valid($registry->session($session->getId())));
    }
    public function testJitNeverRecreatesDisabledBinding(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens]=$this->setupFlow(false,true,true,true);
        self::assertTrue($manager->supports($request));
        self::assertStringEndsWith('/oidc?failed=1',$manager->authenticateRequest($request)->headers->get('Location'));
        self::assertNull($tokens->getToken());
    }
    public function testLocalTotpIsNotBypassed(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens]=$this->setupFlow(true,true);
        self::assertTrue($manager->supports($request));
        self::assertStringEndsWith('/oidc?failed=1',$manager->authenticateRequest($request)->headers->get('Location'));
        self::assertNull($tokens->getToken());
        self::assertFalse($session->has(SessionSubscriber::MARKER));
    }
}
