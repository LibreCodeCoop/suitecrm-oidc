<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Controller;

use App\Module\Users\Entity\User;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Protocol\OriginPolicy;
use LibreCode\SuiteCrmOidc\Security\{McpApprovalProof,NativeUsers,Responses,SessionSubscriber};
use LibreCode\SuiteCrmOidc\Storage\Registry;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\{Request,Response,RedirectResponse};
use Symfony\Component\Routing\Attribute\Route;

/** Browser approval authentication in the main Symfony firewall only. */
final class McpApprovalController
{
    public const PENDING='lc_oidc_mcp_approval';
    public function __construct(private readonly Settings $settings,private readonly McpApprovalProof $proof,
        private readonly Security $security,private readonly Registry $registry,private readonly NativeUsers $users){}

    #[Route('/oidc/mcp-approval',name:'lc_oidc_mcp_approval',methods:['GET'])]
    public function approval(Request $request): Response
    {
        if(!$this->proof->enabled())return new Response('',404);
        try {
            if(OriginPolicy::origin($request->getSchemeAndHttpHost())!==OriginPolicy::origin($this->settings->baseUrl))throw new \RuntimeException();
            $session=$request->getSession();
            if($request->query->has('state')){
                $state=$request->query->all()['state'];
                if(!McpApprovalProof::validState($state))throw new \RuntimeException();
                $session->set(self::PENDING,['state'=>$state,'expires'=>time()+300]);
            }
            $pending=$session->get(self::PENDING);
            if(!is_array($pending)||!McpApprovalProof::validState($pending['state']??null)||($pending['expires']??0)<=time()){
                $session->remove(self::PENDING);
                throw new \RuntimeException();
            }
            $user=$this->security->getUser();
            if($user===null && $this->settings->defaultProvider!==null){
                return Responses::safe(new RedirectResponse($this->settings->baseUrl.'/oidc/login/'.$this->settings->defaultProvider,303));
            }
            // Never accept a username, subject, role or callback supplied by the browser.
            if(!$user instanceof User || !$this->security->isGranted('IS_AUTHENTICATED_FULLY')
                || !$session->has(SessionSubscriber::MARKER))throw new \RuntimeException();
            $row=$this->registry->session($session->getId());
            if(!$row||!$this->registry->valid($row)||$row['user_id']!==$user->getId())throw new \RuntimeException();
            $native=$this->users->resolve($row['user_id']);
            if($native->getId()!==$user->getId())throw new \RuntimeException();
            $session->remove(self::PENDING);
            return Responses::safe(new RedirectResponse($this->proof->destination($pending['state'],$user->getId(),$native->getIsAdmin()===true),303));
        }catch(\Throwable){
            return Responses::safe(new Response('MCP approval authentication unavailable. Reopen the proposal after signing in.',401));
        }
    }
}
