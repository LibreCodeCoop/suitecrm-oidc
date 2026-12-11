<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;
use LibreCode\SuiteCrmOidc\Security\LegacyGuard;
use LibreCode\SuiteCrmOidc\Storage\Registry;

final class LegacyGuardTest extends TestCase
{
    public function testUnknownAndRevokedSessionsWithNativeUserCollationIsolation(): void
    {
        $settings=$this->settings();$provider=$settings->providers['idp'];[$db,$registry]=$this->registry($settings);
        $db->executeStatement('CREATE TABLE users (id VARCHAR(36) PRIMARY KEY,status VARCHAR(20),deleted INT,portal_only INT,is_group INT)');
        $db->insert('users',['id'=>'native-id','status'=>'Active','deleted'=>0,'portal_only'=>0,'is_group'=>0]);
        $registry->bind($provider,'test-subject','native-id');
        $registry->create($provider,$this->claims(),'native-id','federated-session');
        // Model the DBManager query/fetch API and a native table with incompatible collation.
        $legacy=new class($db){
            public function __construct(private \Doctrine\DBAL\Connection $db){}
            public function query(string $sql,...$args){
                if(preg_match('/JOIN\s+users\b/i',$sql))return false;
                return $this->db->executeQuery($sql);
            }
            public function fetchByAssoc($result,bool $encode=false){return $result->fetchAssociative();}
        };
        $guard=new LegacyGuard();
        self::assertTrue($guard->allows($legacy,$settings,Registry::sessionKey('unknown')));
        self::assertTrue($guard->allows($legacy,$settings,Registry::sessionKey('federated-session')));
        $db->update('users',['status'=>'Inactive'],['id'=>'native-id']);
        self::assertFalse($guard->allows($legacy,$settings,Registry::sessionKey('federated-session')));
        $db->update('users',['status'=>'Active'],['id'=>'native-id']);
        $registry->revoke('federated-session');
        self::assertFalse($guard->allows($legacy,$settings,Registry::sessionKey('federated-session')));
        self::assertTrue($guard->allows($legacy,$settings,Registry::sessionKey('unknown')));
        self::assertFalse($guard->allows($legacy,$settings,'not-a-hash'));
    }
}
