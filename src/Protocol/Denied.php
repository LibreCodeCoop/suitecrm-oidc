<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace LibreCode\SuiteCrmOidc\Protocol;

use RuntimeException;

/** A stable non-sensitive reason code, never an upstream exception message. */
final class Denied extends RuntimeException
{
    public function __construct(public readonly string $reason)
    {
        parent::__construct($reason);
    }
}
