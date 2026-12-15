<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;
use App\Authentication\LegacyHandler\Authentication;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Protocol\OidcClient;
use LibreCode\SuiteCrmOidc\Storage\Registry;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\{JsonResponse,RedirectResponse};
use Symfony\Component\HttpKernel\Event\{RequestEvent,ExceptionEvent};
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Event\{LoginSuccessEvent,LogoutEvent};

final class SessionSubscriber implements EventSubscriberInterface
{
    public const MARKER='lc_oidc_session';
    public function __construct(private readonly Registry $registry,private readonly Settings $settings,private readonly NativeUsers $users,private readonly TokenStorageInterface $tokens,private readonly OidcClient $protocol,private readonly OidcAuthenticator $authenticator,private readonly Authentication $legacy){}
    public static function getSubscribedEvents(): array
    {
        return [LoginSuccessEvent::class=>['login',-1024],LogoutEvent::class=>['logout',128],RequestEvent::class=>['request',7],ExceptionEvent::class=>['exception',128]];
    }
    public function login(LoginSuccessEvent $event): void
    {
        $request=$event->getRequest();
        $verified=$this->authenticator->takeVerified();
        if(!is_array($verified))return;
        [$provider,$claims,$id]=$verified;
        try{
            if($event->getUser()->getId()!==$id)throw new \RuntimeException();
            $session=$request->getSession();
            $this->registry->create($provider,$claims,$id,$session->getId());
            $session->set(self::MARKER,true);
        }catch(\Throwable){
            $this->clear($request);
            $event->setResponse(Responses::safe(new RedirectResponse($this->settings->baseUrl.'/oidc?failed=1')));
        }
    }
    public function exception(ExceptionEvent $event): void
    {
        if(!$this->authenticator->hasVerified())return;
        $this->authenticator->takeVerified();
        $this->clear($event->getRequest());
        $event->setResponse(Responses::safe(new RedirectResponse($this->settings->baseUrl.'/oidc?failed=1')));
    }
    public function request(RequestEvent $event): void
    {
        if(!$event->isMainRequest())return;
        $r=$event->getRequest();
        if(!$r->hasPreviousSession()||!$r->hasSession())return;
        $s=$r->getSession();
        // Unrelated native/API sessions are not touched. This marker is
        // server-side and cannot be set by request input.
        if(!$s->has(self::MARKER))return;
        try{
            $row=$this->registry->session($s->getId());
            $u=$this->tokens->getToken()?->getUser();
            if($row&&$u&&$this->registry->valid($row)&&$this->users->resolve($row['user_id'])->getId()===$u->getId())return;
        }catch(\Throwable){}
        // Capture only the pending approval state before invalidating the
        // entire session; never preserve authentication or other attributes.
        $state=$r->query->all()['state']??null;
        if(!$r->query->has('state')){
            $pending=$s->get(\LibreCode\SuiteCrmOidc\Controller\McpApprovalController::PENDING);
            if(is_array($pending)&&($pending['expires']??0)>time()){
                $state=$pending['state']??null;
            }
        }
        $this->clear($r);
        // Only the browser approval entry point may restart interactive login.
        // APIs and other requests still receive the original fail-closed 401.
        if($r->isMethod('GET')&&$r->attributes->get('_route')==='lc_oidc_mcp_approval'
            &&McpApprovalProof::validState($state)){
            $event->setResponse(Responses::safe(new RedirectResponse($this->settings->baseUrl.'/oidc/mcp-approval?'.http_build_query(['state'=>$state],'','&',PHP_QUERY_RFC3986),303)));
            return;
        }
        $event->setResponse(Responses::safe(new JsonResponse(['error'=>'Federated session expired or revoked'],401)));
    }
    private function clear(\Symfony\Component\HttpFoundation\Request $request): void
    {
        $this->tokens->setToken(null);
        // Native logout destroys the legacy PHP session, not only Symfony's
        // attribute bags. Do not migrate legacy authentication into a new ID.
        try{$this->legacy->logout();}catch(\Throwable){}
        if(isset($_SESSION)&&is_array($_SESSION)){
            foreach(array_keys($_SESSION) as $key){
                if(!str_starts_with((string)$key,'_sf2_'))unset($_SESSION[$key]);
            }
        }
        if($request->hasSession())$request->getSession()->invalidate();
    }
    public function logout(LogoutEvent $event): void
    {
        $r=$event->getRequest();
        if(!$r->hasSession()||!$r->getSession()->has(self::MARKER))return;
        try{
            $row=$this->registry->revoke($r->getSession()->getId());
            if(!$row||!$r->attributes->getBoolean('_lc_oidc_federated_logout'))return;
            $p=$this->settings->providers[$row['provider']]??null;
            if($p===null||$p->revision!==$row['revision'])return;
            $url=$this->protocol->remoteLogout($p,$this->settings->decrypt($row['id_token']),$this->settings->decrypt($row['access_token']));
            if($url!==null)$event->setResponse(Responses::safe(new RedirectResponse($url)));
        }catch(\Throwable){
            // The native logout listeners still destroy the local session.
        }
    }
}
