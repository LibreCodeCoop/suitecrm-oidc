<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Console\OidcCommand;
use LibreCode\SuiteCrmOidc\Controller\{OidcController,McpApprovalController};
use LibreCode\SuiteCrmOidc\Protocol\OidcClient;
use LibreCode\SuiteCrmOidc\Security\{DefaultLoginSubscriber,NativeUsers,NativeProvisioning,OidcAuthenticator,SessionSubscriber,McpApprovalProof};
use LibreCode\SuiteCrmOidc\Storage\{Registry,Schema};
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

return static function(ContainerConfigurator $config): void {
    $config->parameters()->set('env(SUITECRM_OIDC_CONFIG)','');
    $config->parameters()->set('env(SUITECRM_MCP_APPROVAL_CALLBACK)','');
    $config->parameters()->set('env(SUITECRM_MCP_APPROVAL_SIGNING_KEY_FILE)','');
    $services=$config->services();
    $services->defaults()->autowire()->autoconfigure();
    $services->set(Settings::class)->args(['%env(SUITECRM_OIDC_CONFIG)%']);
    foreach([OidcClient::class,Schema::class,Registry::class,NativeUsers::class,NativeProvisioning::class,OidcAuthenticator::class,SessionSubscriber::class,OidcCommand::class] as $class) {
        $services->set($class);
    }
    $services->set(McpApprovalProof::class)->arg('$callback','%env(SUITECRM_MCP_APPROVAL_CALLBACK)%')->arg('$seedFile','%env(SUITECRM_MCP_APPROVAL_SIGNING_KEY_FILE)%');
    $services->set(McpApprovalController::class)->tag('controller.service_arguments');
    $services->set(OidcController::class)->arg('$limiter', service('limiter.lc_oidc_request'))->tag('controller.service_arguments');
    $config->extension('framework',['rate_limiter'=>['lc_oidc_request'=>['policy'=>'sliding_window','limit'=>60,'interval'=>'1 minute']]]);
    // The extension root config is imported exactly once by SuiteCRM 8.
    // Do not register a new firewall or replace the native provider.
    $main=['custom_authenticators'=>[OidcAuthenticator::class]];
    if(($_ENV['AUTH_TYPE']??'native')==='native'){
        $main['entry_point']=OidcAuthenticator::class;
        $services->set(DefaultLoginSubscriber::class);
    }
    $config->extension('security',['firewalls'=>['main'=>$main]]);
};
