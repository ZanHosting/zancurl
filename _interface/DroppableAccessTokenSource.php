<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_interface;

use SensitiveParameter;

/**
 * An AccessTokenSource that an API client can notify when a token is rejected
 * with 401 before expiration, allowing the source to discard it and fetch a
 * fresh one. Rate-limiting or debouncing of drops is up to the implementation.
 */
interface DroppableAccessTokenSource extends AccessTokenSource
{
    /** Called when the API rejects a `$token` returned by accessToken(). */
    public function dropRefused(#[SensitiveParameter] string $token): void;
}
