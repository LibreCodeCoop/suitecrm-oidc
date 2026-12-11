<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Controller;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Protocol\{Denied,OidcClient,OriginPolicy};
use LibreCode\SuiteCrmOidc\Storage\Registry;
use LibreCode\SuiteCrmOidc\Security\{OidcAuthenticator,Responses};
use Symfony\Component\HttpFoundation\{Request,Response,RedirectResponse};
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

final class OidcController
{
    public function __construct(private readonly Settings $settings,private readonly OidcClient $protocol,private readonly Registry $registry,private readonly TokenStorageInterface $tokens,private readonly Security $security,private readonly CsrfTokenManagerInterface $csrf,private readonly RateLimiterFactory $limiter){}
    #[Route('/oidc',name:'lc_oidc_index',methods:['GET'])]
    public function index(Request $request): Response
    {
        if(!$this->settings->enabled)return new Response('',404);
        $base=htmlspecialchars($this->settings->baseUrl,ENT_QUOTES,'UTF-8');
        $body='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SuiteCRM — OpenID Connect</title><main><h1>SuiteCRM — OpenID Connect</h1>';
        if($request->query->has('failed'))$body.='<p role="alert">Federated authentication failed. Contact your administrator.</p>';
        if($request->hasSession()&&$request->getSession()->has(\LibreCode\SuiteCrmOidc\Security\SessionSubscriber::MARKER)){
            $token=htmlspecialchars($this->csrf->getToken('lc_oidc_logout')->getValue(),ENT_QUOTES,'UTF-8');
            $body.='<form method="post" action="'.$base.'/oidc/sign-out"><input type="hidden" name="_token" value="'.$token.'"><button>Sign out of identity provider</button></form>';
        }
        foreach($this->settings->providers as $p)$body.='<p><a href="'.$base.'/oidc/login/'.$p->slug.'">'.htmlspecialchars($p->label,ENT_QUOTES,'UTF-8').'</a></p>';
        $native=$this->settings->defaultProvider===null?'/':'/?native=1';
        return Responses::safe(new Response($body.'<p><a href="'.$base.$native.'">Native SuiteCRM login</a></p><p>Supercharged by SuiteCRM</p></main></html>',200,['Content-Type'=>'text/html; charset=UTF-8']));
    }
    #[Route('/oidc/login/{slug}',name:'lc_oidc_begin',methods:['GET'])]
    public function begin(Request $request,string $slug): Response
    {
        if(!$this->settings->enabled)return new Response('',404);
        if(!$this->limiter->create('begin:'.($request->getClientIp()??'unknown'))->consume()->isAccepted())return Responses::safe(new Response('Too many requests',429));
        try{
            if($this->tokens->getToken()?->getUser()!==null)return Responses::safe(new RedirectResponse($this->settings->baseUrl.'/'));
            if(OriginPolicy::origin($request->getSchemeAndHttpHost())!==OriginPolicy::origin($this->settings->baseUrl))throw new Denied('invalid_host');
            $p=$this->settings->provider($slug);
            $s=$request->getSession();$s->start();
            $params=$this->registry->begin($p,$s->getId());
            $s->set(OidcAuthenticator::ATTEMPT,$params);
            return Responses::safe(new RedirectResponse($this->protocol->authorizationUrl($p,$params)));
        }catch(\Throwable){return Responses::safe(new Response('Federated sign-in unavailable.',400));}
    }
    #[Route('/oidc/callback/{slug}',name:'lc_oidc_callback',methods:['GET'])]
    public function callback(): Response
    {
        // Successful callbacks are consumed by the firewall authenticator.
        return Responses::safe(new Response('Authentication required.',401));
    }
    #[Route('/oidc/sign-out',name:'lc_oidc_sign_out',methods:['POST'])]
    public function signOut(Request $request): Response
    {
        $token=$request->request->all()['_token']??null;
        if(!is_string($token)||!$this->csrf->isTokenValid(new CsrfToken('lc_oidc_logout',$token))
            ||!$request->getSession()->has(\LibreCode\SuiteCrmOidc\Security\SessionSubscriber::MARKER))return Responses::safe(new Response('Forbidden',403));
        $request->attributes->set('_lc_oidc_federated_logout',true);
        return Responses::safe($this->security->logout(false)??new RedirectResponse($this->settings->baseUrl.'/oidc'));
    }
    #[Route('/oidc/logged-out',name:'lc_oidc_logged_out',methods:['GET'])]
    public function loggedOut(): Response{return Responses::safe(new RedirectResponse($this->settings->baseUrl.'/oidc'));}
    #[Route('/oidc/backchannel/{slug}',name:'lc_oidc_backchannel',methods:['POST'])]
    public function backchannel(Request $request,string $slug): Response
    {
        if(!$this->settings->enabled)return new Response('',404);
        if(!$this->limiter->create('backchannel:'.($request->getClientIp()??'unknown'))->consume()->isAccepted())return Responses::safe(new Response('Too many requests',429));
        try{
            if($request->query->has('logout_token'))throw new Denied('invalid_logout_token');
            $p=$this->settings->provider($slug);$token=$request->request->all()['logout_token']??null;
            if(!is_string($token)||$token==='')throw new Denied('invalid_logout_token');
            $this->registry->backchannel($p,$this->protocol->logoutClaims($p,$token));
            return Responses::safe(new Response('',200));
        }catch(\Throwable){return Responses::safe(new Response('Invalid logout token.',400));}
    }
}
