<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Install in public/legacy/custom/Extension/application/Ext/LogicHooks/
// then use SuiteCRM's native Quick Repair & Rebuild.
$hook_array['after_entry_point'][] = [
    1,
    'LibreCode OIDC legacy session guard',
    'custom/include/LibreCodeOidc/LegacyHook.php',
    'LibreCodeOidcLegacyHook',
    'check',
];
