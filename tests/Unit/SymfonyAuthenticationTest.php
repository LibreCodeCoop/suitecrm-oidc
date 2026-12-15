<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;
use LibreCode\SuiteCrmOidc\Protocol\OidcClient;
use LibreCode\SuiteCrmOidc\Controller\McpApprovalController;
use LibreCode\SuiteCrmOidc\Security\McpApprovalProof;
use Symfony\Bundle\SecurityBundle\Security;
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
    private function setupFlow(bool $localMfa=false,bool $bind=true,bool $jit=false,bool $disabled=false,string $userId='native-id'): array
    {
        if(!class_exists(\App\Module\Users\Entity\User::class,false))class_alias(NativeUser::class,\App\Module\Users\Entity\User::class);
        if(!class_exists(\App\Authentication\LegacyHandler\Authentication::class,false))class_alias(LegacyAuthentication::class,\App\Authentication\LegacyHandler\Authentication::class);
        $settings=$this->settings($jit?['provisioning'=>['group'=>'Accounting','provisioner_id'=>'actor','role_id'=>'role','security_group_id'=>'group']]:[]);$p=$settings->providers['idp'];[$db,$registry]=$this->registry($settings);
        if($bind)$registry->bind($p,'test-subject',$userId);
        if($disabled)$registry->disable($p,'test-subject',$userId);
        $users=new class($localMfa,$userId) extends NativeUsers {
            public function __construct(private readonly bool $mfa,private readonly string $id,public bool $admin=false){}
            public function resolve(string $id): \App\Module\Users\Entity\User{return new NativeUser($this->mfa,$this->id,$this->admin);}
        };
        $idp=new IdentityProvider();$protocol=new OidcClient($idp);$tokens=new TokenStorage();
        $provisioning=null;
        if($jit){
            $provisioning=$this->createMock(NativeProvisioning::class);
            $provisioning->expects($bind?$this->never():$this->once())->method('create')
                ->willReturnCallback(fn($provider,$claims)=>$registry->bind($provider,$claims['subject'],$userId));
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
        return [$manager,$request,$session,$original,$registry,$tokens,$subscriber,$p,$legacy,$idp,$settings,$users];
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

    public function testMcpApprovalResumesAfterRealSessionMigrationAndDeniesRevokedSession(): void
    {
        $id='aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa';
        [$manager,$request,$session,$original,$registry,$tokens,$subscriber,$provider,$legacy,$idp,$settings,$users]=$this->setupFlow(false,true,false,false,$id);
        $state=str_repeat('a',43);
        $session->set(McpApprovalController::PENDING,['state'=>$state,'expires'=>time()+300]);
        self::assertTrue($manager->supports($request));
        $response=$manager->authenticateRequest($request);
        self::assertSame('https://rp.example.test/oidc/mcp-approval',$response->headers->get('Location'));
        self::assertNotSame($original,$session->getId());
        self::assertTrue($registry->valid($registry->session($session->getId())));
        $key=tempnam(sys_get_temp_dir(),'oidc-mcp-fixture-');
        chmod($key,0600);
        file_put_contents($key,base64_encode(random_bytes(32)));
        try{
            $security=$this->createMock(Security::class);
            $security->method('getUser')->willReturn($tokens->getToken()->getUser());
            $security->method('isGranted')->with('IS_AUTHENTICATED_FULLY')->willReturn(true);
            $callback='https://rp.example.test/suitecrm-mcp-auth/callback';
            $controller=new McpApprovalController($settings,new McpApprovalProof($settings,$callback,$key),$security,$registry,$users);
            $next=Request::create('https://rp.example.test/oidc/mcp-approval');
            $next->setSession($session);
            $result=$controller->approval($next);
            self::assertSame(303,$result->getStatusCode());
            self::assertStringStartsWith($callback.'?state='.$state.'&code=',$result->headers->get('Location'));
            self::assertFalse($session->has(McpApprovalController::PENDING));
            self::assertSame(401,$controller->approval($next)->getStatusCode());
            // The capability must come from the fresh native account, not the
            // cached login token, provider attributes or the browser query.
            $public=base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair(base64_decode(file_get_contents($key),true))));
            $claims=function($response)use($public){
                parse_str((string)parse_url($response->headers->get('Location'),PHP_URL_QUERY),$q);
                return \Firebase\JWT\JWT::decode($q['code'],new \Firebase\JWT\Key($public,'EdDSA'));
            };
            self::assertFalse($claims($result)->system_admin);
            $users->admin=true;
            $entry=Request::create('https://rp.example.test/oidc/mcp-approval?state='.str_repeat('b',43).'&system_admin=false');
            $entry->setSession($session);
            self::assertTrue($claims($controller->approval($entry))->system_admin);
            $users->admin=false;
            $entry=Request::create('https://rp.example.test/oidc/mcp-approval?state='.str_repeat('c',43).'&system_admin=true');
            $entry->setSession($session);
            self::assertFalse($claims($controller->approval($entry))->system_admin);
            $registry->revoke($session->getId());
            $revoked=Request::create('https://rp.example.test/oidc/mcp-approval?state='.$state);
            $revoked->setSession($session);
            self::assertSame(401,$controller->approval($revoked)->getStatusCode());
        }finally{unlink($key);}
    }

    public function testExpiredApprovalEntryRestartsWithoutPreservingRevokedAuthentication(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens,$subscriber]=$this->setupFlow();
        self::assertTrue($manager->supports($request));
        $manager->authenticateRequest($request);
        $registry->revoke($session->getId());
        $state=str_repeat('b',43);
        $next=Request::create('https://rp.example.test/oidc/mcp-approval?state='.$state,'GET',[],[$session->getName()=>$session->getId()]);
        $next->attributes->set('_route','lc_oidc_mcp_approval');
        $next->setSession($session);
        $event=new RequestEvent($this->createMock(HttpKernelInterface::class),$next,HttpKernelInterface::MAIN_REQUEST);
        $subscriber->request($event);
        self::assertSame(303,$event->getResponse()->getStatusCode());
        self::assertSame('https://rp.example.test/oidc/mcp-approval?state='.$state,$event->getResponse()->headers->get('Location'));
        self::assertNull($tokens->getToken());
        self::assertFalse($session->has(SessionSubscriber::MARKER));
    }

    public function testRevokedResumedApprovalRestartsWithPendingStateOnly(): void
    {
        [$manager,$request,$session,$original,$registry,$tokens,$subscriber]=$this->setupFlow();
        self::assertTrue($manager->supports($request));
        $manager->authenticateRequest($request);
        $registry->revoke($session->getId());
        $state=str_repeat('c',43);
        $session->set(McpApprovalController::PENDING,['state'=>$state,'expires'=>time()+120]);
        $next=Request::create('https://rp.example.test/oidc/mcp-approval','GET',[],[$session->getName()=>$session->getId()]);
        $next->attributes->set('_route','lc_oidc_mcp_approval');
        $next->setSession($session);
        $event=new RequestEvent($this->createMock(HttpKernelInterface::class),$next,HttpKernelInterface::MAIN_REQUEST);
        $subscriber->request($event);
        self::assertSame(303,$event->getResponse()->getStatusCode());
        self::assertSame('https://rp.example.test/oidc/mcp-approval?state='.$state,$event->getResponse()->headers->get('Location'));
        self::assertFalse($session->has(McpApprovalController::PENDING));
        self::assertFalse($session->has(SessionSubscriber::MARKER));
        self::assertNull($tokens->getToken());
    }
}
