<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Unit;
use Doctrine\DBAL\DriverManager;
use LibreCode\SuiteCrmOidc\Config\Settings;
use LibreCode\SuiteCrmOidc\Storage\{Schema,Registry};
use PHPUnit\Framework\TestCase as Base;
use Symfony\Component\Yaml\Yaml;

abstract class TestCase extends Base
{
    private string $dir;
    protected function setUp(): void
    {
        parent::setUp();
        $this->dir=sys_get_temp_dir().'/suitecrm-oidc-'.bin2hex(random_bytes(10));
        mkdir($this->dir,0700);
    }
    protected function tearDown(): void
    {
        foreach(glob($this->dir.'/*') as $file)unlink($file);
        rmdir($this->dir);
        parent::tearDown();
    }
    protected function settings(array $overrides=[],bool $enabled=true,array $settingsOverrides=[]): Settings
    {
        $p=$this->dir.'/secret';file_put_contents($p,'test-secret-only');chmod($p,0600);
        $key=$this->dir.'/key';file_put_contents($key,base64_encode(random_bytes(32)));chmod($key,0600);
        $config=$this->dir.'/config.yaml';
        file_put_contents($config,Yaml::dump(array_replace([
            'enabled'=>$enabled,'base_url'=>'https://rp.example.test',
            'trusted_origins'=>['https://idp.example.test','https://other.example.test'],
            'token_key_file'=>$key,
            'providers'=>['idp'=>array_replace([
                'issuer'=>'https://idp.example.test','label'=>'Test IdP','client_id'=>'test-client',
                'client_secret_file'=>$p,'scopes'=>'openid profile email groups','required_groups'=>['Accounting'],
                'rp_logout'=>true,'backchannel_logout'=>true,'revoke_tokens'=>true,
            ],$overrides)],
        ],$settingsOverrides),10,2));chmod($config,0600);
        return new Settings($config);
    }
    protected function registry(Settings $settings): array
    {
        $db=DriverManager::getConnection(['driver'=>'pdo_sqlite','memory'=>true]);
        (new Schema($db))->install();(new Schema($db))->install();
        return [$db,new Registry($db,$settings)];
    }
    protected function claims(array $overrides=[]): array
    {
        return array_replace(['subject'=>'test-subject','sid'=>'test-sid','issued_at'=>time(),'id_token'=>'synthetic-id','access_token'=>'synthetic-access','groups'=>['Accounting']],$overrides);
    }
}
