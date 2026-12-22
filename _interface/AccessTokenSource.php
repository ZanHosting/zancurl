<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_interface;

/**
 * Where a program gets the bearer credential it sends an API: an access
 * token kept fresh, or a static key sent as it is. Null when none can be
 * had now, which the caller answers as the API being unreachable.
 */
interface AccessTokenSource
{
    public function accessToken(): ?string;
}
