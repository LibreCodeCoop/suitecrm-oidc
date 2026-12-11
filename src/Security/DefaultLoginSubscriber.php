<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;

use LibreCode\SuiteCrmOidc\Config\Settings;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

/** Opt-in direct login on the native SuiteCRM home route, not the API. */
final class DefaultLoginSubscriber implements EventSubscriberInterface
{
    public function __construct(private readonly Settings $settings,private readonly TokenStorageInterface $tokens){}
    public static function getSubscribedEvents(): array
    {
        // Run after the firewall and federated session validation.
        return [RequestEvent::class=>['request',6]];
    }
    public function request(RequestEvent $event): void
    {
        if(!$event->isMainRequest()||!$this->settings->enabled||$this->settings->defaultProvider===null)return;
        $request=$event->getRequest();
        if(!$request->isMethod('GET')||$request->attributes->get('_route')!=='index')return;
        if(($request->query->all()['native']??null)==='1'||$this->tokens->getToken()?->getUser()!==null)return;
        $event->setResponse(Responses::safe(new RedirectResponse($this->settings->baseUrl.'/oidc/login/'.$this->settings->defaultProvider)));
    }
}
