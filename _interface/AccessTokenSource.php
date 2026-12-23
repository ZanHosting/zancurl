<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_interface;

/**
 * Provides the bearer credential sent to an API—either a refreshed access token
 * or a static API key. Returns null when no token is currently available, which
 * callers treat as the API being unreachable.
 */
interface AccessTokenSource
{
    public function accessToken(): ?string;
}
