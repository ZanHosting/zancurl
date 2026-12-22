<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_interface;

use SensitiveParameter;

/**
 * A source of access tokens that an API client tells when the API
 * refused one of its tokens before the token's end (a 401), so that the
 * source can forget it and get a new one rather than keep sending it
 * until it runs out. The source decides how often it acts on that.
 */
interface DroppableAccessTokenSource extends AccessTokenSource
{
    /** The API refused `$token`, which accessToken() gave. */
    public function dropRefused(#[SensitiveParameter] string $token): void;
}
