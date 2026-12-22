<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_dto;

use function array_key_last;
use function is_array;

/** Response DTO returned by ZanCURL::sendRequest(). */
final class CurlResponse
{
    public function __construct(
        public string $body = '',
        public string $errorMessage = '',
        public int $httpStatusCode = 0,
        /** Whether the transfer stopped because the body grew past the request's maxReturnBytes. */ public bool $exceededMaxReturnBytes = false,
        /** Whether a request limited to public destinations was not sent because its destination is not a public one; a hostname that does not resolve is not refused, it fails as unreachable. */ public bool $destinationRefused = false,
        /** Whether the transfer stopped because it reached the request's time limit, waiting to connect or for the answer. */ public bool $timedOut = false,
        /**
         * Whether the request certainly never reached the server: it was
         * refused before it was sent, the server's name or the proxy's
         * did not resolve, or the connection or its TLS handshake failed.
         * A request that failed in any other way, a timeout included, may
         * have reached it.
         */
        public bool $requestNeverSent = false,
        /**
         * The answer's headers by their lower-case names, a value for each
         * name sent once and a list for one sent more often; empty when no
         * answer came. A request sent among others (ZanCurl::sendPooled())
         * has only these to read them from.
         *
         * @var array<string, string|list<string>>
         */
        public array $headers = [],
    ) {}

    /** A header's value as the answer sent it, the last when it was sent more than once; null when it was not sent. */
    public function header(string $lowerCaseName): ?string
    {
        $value = $this->headers[$lowerCaseName] ?? null;
        return is_array(value: $value) ? $value[array_key_last(array: $value)] ?? null : $value;
    }

    public function isError(): bool
    {
        return $this->errorMessage !== '';
    }
}
