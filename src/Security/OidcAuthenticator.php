<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Controller\McpApprovalController;
use LibreCode\SuiteCrmOidc\Protocol\{Denied,OidcClient,OriginPolicy};
use LibreCode\SuiteCrmOidc\Storage\Registry;
use Symfony\Component\HttpFoundation\{Request,Response,RedirectResponse,JsonResponse};
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\{Passport,SelfValidatingPassport};
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;

final class OidcAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    public const ATTEMPT='lc_oidc_attempt';
    private ?array $verified = null;
    public function __construct(private readonly Settings $settings,private readonly OidcClient $protocol,private readonly Registry $registry,private readonly NativeUsers $users,private readonly TokenStorageInterface $tokens,private readonly ?NativeProvisioning $provisioning=null){}
    public function supports(Request $request): ?bool
    {
        return $this->settings->enabled&&$request->attributes->get('_route')==='lc_oidc_callback'&&$request->isMethod('GET');
    }
    public function authenticate(Request $request): Passport
    {
        try{
            if($this->tokens->getToken()?->getUser()!==null)throw new Denied('already_authenticated');
            if(OriginPolicy::origin($request->getSchemeAndHttpHost())!==OriginPolicy::origin($this->settings->baseUrl))throw new Denied('invalid_host');
            $provider=$this->settings->provider($request->attributes->getString('slug'));
            $attempt=$request->getSession()->remove(self::ATTEMPT);
            $state=$request->query->all()['state']??null;
            if(!is_array($attempt)||!is_string($state))throw new Denied('invalid_state');
            $this->registry->consume($provider,$request->getSession()->getId(),$state,$attempt);
            $code=$request->query->all()['code']??null;$iss=$request->query->all()['iss']??null;
            if(!is_string($code)||$code===''||strlen($code)>8192||($iss!==null&&!is_string($iss))||$request->query->has('error')||$request->query->has('id_token')||$request->query->has('access_token')||$request->query->has('response'))throw new Denied('invalid_callback');
            $claims=$this->protocol->exchange($provider,$attempt,$code,$iss);
            $identity=$this->registry->findIdentity($provider,$claims['subject']);
            if($identity===null){
                if($this->provisioning===null||$provider->provisioning===null)throw new Denied('identity_denied');
                $this->provisioning->create($provider,$claims);
                $identity=$this->registry->identity($provider,$claims['subject']);
            }
            $user=$this->users->resolve($identity['user_id']);
            // Do not bypass an already configured local second factor. The
            // current preview only supports IdP MFA on non-local-TOTP accounts.
            if($user->isTotpAuthenticationEnabled())throw new Denied('native_mfa_required');
            $this->verified=[$provider,$claims,$user->getId()];
            return new SelfValidatingPassport(new UserBadge($user->getUserIdentifier(),fn(string $identifier)=>$user));
        }catch(\Throwable $e){
            try{$this->registry->audit('login',$e instanceof Denied?$e->reason:'provider_error');}catch(\Throwable){}
            throw new AuthenticationException('Federated authentication failed.');
        }
    }
    public function takeVerified(): ?array
    {
        $verified=$this->verified;$this->verified=null;return $verified;
    }
    public function hasVerified(): bool {return $this->verified!==null;}
    public function onAuthenticationSuccess(Request $request,TokenInterface $token,string $firewallName): ?Response
    {
        $pending=$request->getSession()->get(McpApprovalController::PENDING);
        $path=is_array($pending)&&McpApprovalProof::validState($pending['state']??null)&&($pending['expires']??0)>time()
            ? '/oidc/mcp-approval' : '/';
        return Responses::safe(new RedirectResponse($this->settings->baseUrl.$path));
    }
    public function onAuthenticationFailure(Request $request,AuthenticationException $exception): ?Response
    {
        $this->verified=null;
        if($request->hasSession())$request->getSession()->remove(McpApprovalController::PENDING);
        return Responses::safe(new RedirectResponse($this->settings->baseUrl.'/oidc?failed=1'));
    }
    public function start(Request $request,?AuthenticationException $authException=null): Response
    {
        return Responses::safe(new JsonResponse(['error'=>'Authentication required'],401));
    }
}
