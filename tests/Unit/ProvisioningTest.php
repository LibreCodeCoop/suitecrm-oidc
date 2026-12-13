<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;

use LibreCode\SuiteCrmOidc\Security\NativeProvisioning;
use LibreCode\SuiteCrmOidc\Protocol\Denied;
use PHPUnit\Framework\Attributes\DataProvider;

final class ProvisioningTest extends TestCase
{
    private const RULE=['group'=>'Accounting','provisioner_id'=>'actor','role_id'=>'role','security_group_id'=>'group'];

    public function testProvisioningIsOptIn():void
    {
        self::assertNull($this->settings()->providers['idp']->provisioning);
    }

    public function testRuleMustUseAnExplicitAllowedGroup():void
    {
        $s=$this->settings(['provisioning'=>array_replace(self::RULE,['group'=>'Other'])]);
        self::assertFalse($s->enabled);
        self::assertSame('invalid_provisioning',$s->error);
    }

    public function testVerifiedProfile():void
    {
        $p=$this->settings(['provisioning'=>self::RULE])->providers['idp'];
        self::assertSame(['new-user','new@example.test','New User'],NativeProvisioning::profile($p,[
            'subject'=>'new-user','email'=>'NEW@example.test','email_verified'=>true,'groups'=>['Accounting'],'name'=>'New User',
        ]));
    }

    public static function deniedProfiles():array
    {
        return [
            'wrong group'=>[['groups'=>['Other']]],
            'unverified'=>[['email_verified'=>false]],
            'not boolean'=>[['email_verified'=>'true']],
            'noncanonical username'=>[['subject'=>'New.User']],
            'reserved username'=>[['subject'=>'admin']],
            'invalid email'=>[['email'=>'bad']],
        ];
    }

    #[DataProvider('deniedProfiles')]
    public function testInvalidProfile(array $override):void
    {
        $p=$this->settings(['provisioning'=>self::RULE])->providers['idp'];
        $this->expectException(Denied::class);
        NativeProvisioning::profile($p,array_replace([
            'subject'=>'new-user','email'=>'new@example.test','email_verified'=>true,'groups'=>['Accounting'],
        ],$override));
    }
}
