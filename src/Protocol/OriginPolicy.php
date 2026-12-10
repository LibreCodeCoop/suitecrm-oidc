<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace LibreCode\SuiteCrmOidc\Protocol;

final class OriginPolicy
{
    public static function origin(string $url): string
    {
        if ($url === '' || strlen($url) > 2048 || preg_match('/[\x00-\x20\x7f]/', $url) || str_contains($url, chr(92))) {
            throw new Denied('invalid_url');
        }
        $p = parse_url($url);
        if (!is_array($p) || ($p['scheme'] ?? '') !== 'https' || !isset($p['host'])
            || isset($p['user'], $p['pass']) || array_key_exists('user', $p)
            || array_key_exists('pass', $p) || array_key_exists('fragment', $p)) {
            throw new Denied('invalid_url');
        }
        $host = strtolower($p['host']);
        if (!preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $host)
            || filter_var($host, FILTER_VALIDATE_IP) || preg_match('/^\\d+(?:\\.\\d+)+$/D', $host)) {
            throw new Denied('invalid_host');
        }
        $port = $p['port'] ?? 443;
        if ($port < 1 || $port > 65535) {
            throw new Denied('invalid_port');
        }
        return 'https://' . $host . ($port === 443 ? '' : ':' . $port);
    }

    /** @param list<string> $origins */
    public static function requireAllowed(string $url, array $origins): string
    {
        $origin = self::origin($url);
        if (!in_array($origin, $origins, true)) {
            throw new Denied('untrusted_origin');
        }
        return $url;
    }

}
