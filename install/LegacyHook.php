<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
if (!defined('sugarEntry') || !sugarEntry) {
    exit;
}
class LibreCodeOidcLegacyHook
{
    public function check($bean=null,$event=null,$arguments=null): void
    {
        (new \LibreCode\SuiteCrmOidc\Security\LegacyGuard())->check($bean,$event,$arguments);
    }
}
