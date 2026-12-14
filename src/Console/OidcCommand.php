<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Console;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Protocol\{Denied,OidcClient};
use LibreCode\SuiteCrmOidc\Security\NativeUsers;
use LibreCode\SuiteCrmOidc\Storage\{Registry,Schema};
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\{InputArgument,InputInterface};
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name:'lc:oidc',description:'Install, inspect, bind, disable or prune the OIDC extension')]
final class OidcCommand extends Command
{
    public function __construct(private readonly Settings $settings,private readonly Schema $schema,private readonly Registry $registry,private readonly OidcClient $protocol,private readonly NativeUsers $users){parent::__construct();}
    protected function configure(): void
    {
        $this->addArgument('action',InputArgument::REQUIRED,'install|inspect|bind|disable|prune')->addArgument('provider',InputArgument::OPTIONAL)->addArgument('subject',InputArgument::OPTIONAL)->addArgument('user-id',InputArgument::OPTIONAL);
    }
    protected function execute(InputInterface $i,OutputInterface $o): int
    {
        try{
            $action=$i->getArgument('action');
            if($action==='install'){$this->schema->install();$o->writeln('OIDC tables installed.');return self::SUCCESS;}
            if($action==='prune'){$this->registry->prune();$o->writeln('Expired data pruned; session tombstones retained.');return self::SUCCESS;}
            if($this->settings->error!==null)throw new Denied($this->settings->error);
            $p=$this->settings->providers[(string)$i->getArgument('provider')]??throw new Denied('provider_unknown');
            if($action==='inspect'){$o->writeln(json_encode($this->protocol->inspect($p),JSON_THROW_ON_ERROR));return self::SUCCESS;}
            $subject=OidcClient::subject($i->getArgument('subject'));
            if($action==='bind'){$user=$this->users->resolve((string)$i->getArgument('user-id'));$this->registry->bind($p,$subject,$user->getId());$o->writeln('Explicit native account association created.');return self::SUCCESS;}
            if($action==='disable'){$o->writeln('Disabled links: '.$this->registry->disable($p,$subject,(string)$i->getArgument('user-id')));return self::SUCCESS;}
            throw new Denied('unknown_action');
        }catch(\Throwable $e){$o->writeln('<error>OIDC operation failed: '.($e instanceof Denied?$e->reason:'operation_failed ('.get_class($e).')').'</error>');return self::FAILURE;}
    }
}
