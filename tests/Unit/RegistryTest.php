<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use LibreCode\SuiteCrmOidc\Protocol\Denied;
use LibreCode\SuiteCrmOidc\Storage\Registry;

final class RegistryTest extends TestCase
{
    public function testStateBoundToBrowserAndConsumedOnce(): void
    {
        $s=$this->settings();$p=$s->providers['idp'];[$db,$r]=$this->registry($s);
        $a=$r->begin($p,'browser-a');
        try{$r->consume($p,'browser-b',$a['state'],$a);self::fail('Wrong browser accepted');}
        catch(Denied $e){self::assertSame('invalid_state',$e->reason);}
        $r->consume($p,'browser-a',$a['state'],$a);
        $this->expectExceptionMessage('invalid_state');$r->consume($p,'browser-a',$a['state'],$a);
    }
    public function testOnlyExplicitSubjectMapsToNativeId(): void
    {
        $s=$this->settings();$p=$s->providers['idp'];[$db,$r]=$this->registry($s);
        $r->bind($p,'test-subject','native-id');
        self::assertSame('native-id',$r->identity($p,'test-subject')['user_id']);
        $this->expectExceptionMessage('identity_denied');$r->identity($p,'same-email-other-subject');
    }
    public function testDuplicateSubjectCannotRebind(): void
    {
        $s=$this->settings();$p=$s->providers['idp'];[$db,$r]=$this->registry($s);
        $r->bind($p,'test-subject','native-id');
        $this->expectException(UniqueConstraintViolationException::class);$r->bind($p,'test-subject','other-id');
    }
    public function testSessionExpiryUsesEpochAndTokensEncrypted(): void
    {
        $s=$this->settings();$p=$s->providers['idp'];[$db,$r]=$this->registry($s);
        $r->bind($p,'test-subject','native-id');
        $r->create($p,$this->claims(),'native-id','session-a');$row=$r->session('session-a');
        self::assertTrue($r->valid($row));
        self::assertSame(14400,(int)$row['expires']-(int)$row['created']);
        self::assertNotSame('synthetic-id',$row['id_token']);self::assertSame('synthetic-id',$s->decrypt($row['id_token']));
        $db->update('lc_oidc_sessions',['expires'=>time()-1],['session_key'=>Registry::sessionKey('session-a')]);
        $r->prune();$row=$r->session('session-a');self::assertFalse($r->valid($row));self::assertNull($row['id_token']);self::assertNull($row['access_token']);
    }
    public function testBackchannelScopeAndReplay(): void
    {
        $s=$this->settings();$p=$s->providers['idp'];[$db,$r]=$this->registry($s);
        $r->bind($p,'test-subject','native-id');
        $r->create($p,$this->claims(),'native-id','session-a');
        $r->create($p,$this->claims(['sid'=>'other-sid']),'native-id','session-b');
        $logout=['jti'=>'once','subject'=>'test-subject','sid'=>'test-sid','issued_at'=>time()];
        self::assertSame(1,$r->backchannel($p,$logout));self::assertFalse($r->valid($r->session('session-a')));self::assertTrue($r->valid($r->session('session-b')));
        try{$r->backchannel($p,$logout);self::fail('Replay accepted');}catch(Denied $e){self::assertSame('logout_replay',$e->reason);}
        self::assertTrue($r->valid($r->session('session-b')));
        self::assertSame(1,$r->disable($p,'test-subject','native-id'));self::assertFalse($r->valid($r->session('session-b')));
    }
    public function testOperatorDisableRequiresExactNativeAccountAndPreservesOtherSessions(): void
    {
        $s=$this->settings();$p=$s->providers['idp'];[$db,$r]=$this->registry($s);
        $r->bind($p,'test-subject','native-id');$r->bind($p,'other-subject','other-id');
        $r->create($p,$this->claims(),'native-id','session-a');
        $r->create($p,$this->claims(['subject'=>'other-subject']),'other-id','session-b');
        $users=$this->createMock(\LibreCode\SuiteCrmOidc\Security\NativeUsers::class);
        $command=new \LibreCode\SuiteCrmOidc\Console\OidcCommand($s,new \LibreCode\SuiteCrmOidc\Storage\Schema($db),$r,new \LibreCode\SuiteCrmOidc\Protocol\OidcClient(new \LibreCode\SuiteCrmOidc\Tests\Fixtures\IdentityProvider()),$users);
        $tester=new \Symfony\Component\Console\Tester\CommandTester($command);
        $args=['action'=>'disable','provider'=>'idp','subject'=>'test-subject'];
        foreach([[],['user-id'=>'other-id'],['user-id'=>'NATIVE-ID'],['user-id'=>'invalid/id']] as $bad){
            self::assertSame(1,$tester->execute($args+$bad),'Unverified native account accepted');
            self::assertTrue($r->valid($r->session('session-a')));
            self::assertTrue($r->valid($r->session('session-b')));
        }
        self::assertSame(1,$tester->execute(['action'=>'disable','provider'=>'idp','subject'=>'missing-subject','user-id'=>'native-id']));
        self::assertSame(0,$tester->execute($args+['user-id'=>'native-id']));
        self::assertFalse($r->valid($r->session('session-a')));
        self::assertNull($r->session('session-a')['id_token']);
        self::assertNull($r->session('session-a')['access_token']);
        self::assertTrue($r->valid($r->session('session-b')));
        self::assertSame(0,$tester->execute($args+['user-id'=>'native-id']));
        self::assertTrue($r->valid($r->session('session-b')));
        self::assertSame(1,(int)$db->fetchOne("SELECT COUNT(*) FROM lc_oidc_audit WHERE event='disable' AND user_id='native-id'"));
    }

    public function testLogoutArrivingBeforeSessionCreationIsNotLost(): void
    {
        $s=$this->settings();$p=$s->providers['idp'];[$db,$r]=$this->registry($s);
        $r->bind($p,'test-subject','native-id');
        $r->backchannel($p,['jti'=>'before-create','subject'=>'test-subject','sid'=>'test-sid','issued_at'=>time()]);
        $this->expectExceptionMessage('session_revoked');
        $r->create($p,$this->claims(),'native-id','session-a');
    }

    public function testInvalidDeploymentConfigDisablesFederation(): void
    {
        $s=new \LibreCode\SuiteCrmOidc\Config\Settings('/nonexistent-oidc-test.yaml');
        self::assertFalse($s->enabled);
        self::assertSame('invalid_private_file',$s->error);
        self::assertSame([],$s->providers);
    }

    public function testUnknownSessionDoesNotModifyNativeUser(): void
    {
        $s=$this->settings();[$db,$r]=$this->registry($s);
        self::assertNull($r->session('native-session'));self::assertNull($r->revoke('native-session'));
    }
}
