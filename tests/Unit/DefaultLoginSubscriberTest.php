<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;
use LibreCode\SuiteCrmOidc\Security\DefaultLoginSubscriber;
use LibreCode\SuiteCrmOidc\Tests\Fixtures\NativeUser;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;

final class DefaultLoginSubscriberTest extends TestCase
{
    public function testOnlyOptInNativeRootRedirects(): void
    {
        $settings=$this->settings([],true,['default_provider'=>'idp']);
        $tokens=new TokenStorage();
        $listener=new DefaultLoginSubscriber($settings,$tokens);
        foreach([
            ['https://rp.example.test/','GET','index',302],
            ['https://rp.example.test/?native=1','GET','index',null],
            ['https://rp.example.test/api/graphql','GET','api',null],
            ['https://rp.example.test/','POST','index',null],
            ['https://rp.example.test/oidc/callback/idp','GET','lc_oidc_callback',null],
        ] as [$url,$method,$route,$status]){
            $r=Request::create($url,$method);$r->attributes->set('_route',$route);
            $event=new RequestEvent($this->createMock(HttpKernelInterface::class),$r,HttpKernelInterface::MAIN_REQUEST);
            $listener->request($event);
            self::assertSame($status,$event->getResponse()?->getStatusCode());
            if($status===302)self::assertSame('https://rp.example.test/oidc/login/idp',$event->getResponse()->headers->get('Location'));
        }
        $tokens->setToken(new UsernamePasswordToken(new NativeUser(),'main',['ROLE_USER']));
        $r=Request::create('https://rp.example.test/');$r->attributes->set('_route','index');
        $event=new RequestEvent($this->createMock(HttpKernelInterface::class),$r,HttpKernelInterface::MAIN_REQUEST);
        $listener->request($event);self::assertFalse($event->hasResponse());
        $tokens->setToken(null);
        $sub=new RequestEvent($this->createMock(HttpKernelInterface::class),$r,HttpKernelInterface::SUB_REQUEST);
        $listener->request($sub);self::assertFalse($sub->hasResponse());
        $disabled=new DefaultLoginSubscriber($this->settings([],false,['default_provider'=>'idp']),$tokens);
        $r=Request::create('https://rp.example.test/');$r->attributes->set('_route','index');
        $event=new RequestEvent($this->createMock(HttpKernelInterface::class),$r,HttpKernelInterface::MAIN_REQUEST);
        $disabled->request($event);self::assertFalse($event->hasResponse());
        $invalid=$this->settings([],true,['default_provider'=>'unknown']);
        self::assertFalse($invalid->enabled);
        self::assertSame('invalid_default_provider',$invalid->error);
        $unset=new DefaultLoginSubscriber($this->settings(),$tokens);
        $unset->request($event);self::assertFalse($event->hasResponse());
    }
}
