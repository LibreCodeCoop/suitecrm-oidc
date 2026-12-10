<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;
use Symfony\Component\HttpFoundation\Response;
final class Responses
{
    public static function safe(Response $r): Response
    {
        $r->headers->set('Cache-Control','no-store');
        $r->headers->set('Referrer-Policy','no-referrer');
        return $r;
    }
}
