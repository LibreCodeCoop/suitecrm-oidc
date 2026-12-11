<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Fixtures;
/** Test double, not a real legacy CRM session. */
class LegacyAuthentication
{
    public int $logouts=0;
    public function logout(): void{$this->logouts++;}
}
