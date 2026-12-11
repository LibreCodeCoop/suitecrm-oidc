<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Storage;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Schema\Table;

final class Schema
{
    public function __construct(private readonly Connection $db){}
    /** Additive, rerunnable installation; never update native tables. */
    public function install(): void
    {
        $sm=$this->db->createSchemaManager();
        $tables=[];
        $t=new Table('lc_oidc_identities');
        $t->addColumn('identity_key','string',['length'=>64]);$t->setPrimaryKey(['identity_key']);
        $t->addColumn('provider','string',['length'=>64]);
        $t->addColumn('subject','string',['length'=>255]);
        $t->addColumn('user_id','string',['length'=>36]);
        $t->addColumn('enabled','boolean',['default'=>true]);
        $t->addUniqueIndex(['provider','user_id']);$tables[]=$t;
        $t=new Table('lc_oidc_attempts');
        $t->addColumn('state_key','string',['length'=>64]);$t->setPrimaryKey(['state_key']);
        $t->addColumn('browser_key','string',['length'=>64]);$t->addUniqueIndex(['browser_key']);
        $t->addColumn('provider','string',['length'=>64]);$t->addColumn('revision','string',['length'=>64]);
        $t->addColumn('expires','bigint');$t->addIndex(['expires']);$tables[]=$t;
        $t=new Table('lc_oidc_sessions');
        $t->addColumn('session_key','string',['length'=>64]);$t->setPrimaryKey(['session_key']);
        $t->addColumn('identity_key','string',['length'=>64]);$t->addIndex(['identity_key']);
        $t->addColumn('provider','string',['length'=>64]);
        $t->addColumn('revision','string',['length'=>64]);
        $t->addColumn('user_id','string',['length'=>36]);$t->addColumn('sid_key','string',['length'=>64,'notnull'=>false]);
        $t->addColumn('created','bigint');$t->addColumn('issued','bigint');$t->addColumn('expires','bigint');$t->addColumn('revoked','bigint',['notnull'=>false]);
        $t->addColumn('id_token','text',['notnull'=>false]);$t->addColumn('access_token','text',['notnull'=>false]);
        $t->addIndex(['provider','sid_key']);$t->addIndex(['expires']);$tables[]=$t;
        $t=new Table('lc_oidc_replays');$t->addColumn('event_key','string',['length'=>64]);$t->setPrimaryKey(['event_key']);$t->addColumn('provider','string',['length'=>64]);$t->addColumn('identity_key','string',['length'=>64,'notnull'=>false]);$t->addColumn('sid_key','string',['length'=>64,'notnull'=>false]);$t->addColumn('issued','bigint');$t->addIndex(['provider','issued']);$t->addColumn('expires','bigint');$t->addIndex(['expires']);$tables[]=$t;
        $t=new Table('lc_oidc_audit');$t->addColumn('id','string',['length'=>32]);$t->setPrimaryKey(['id']);$t->addColumn('event','string',['length'=>48]);$t->addColumn('result','string',['length'=>48]);$t->addColumn('provider','string',['length'=>64,'notnull'=>false]);$t->addColumn('user_id','string',['length'=>36,'notnull'=>false]);$t->addColumn('created','bigint');$t->addIndex(['created']);$tables[]=$t;
        foreach($tables as $table) {
            try {
                $this->db->executeQuery('SELECT 1 FROM '.$table->getName().' WHERE 1=0')->free();
            } catch (\Doctrine\DBAL\Exception\TableNotFoundException) {
                $sm->createTable($table);
            }
        }
    }
}
