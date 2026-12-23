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
        /** True if the transfer stopped because the response body exceeded maxReturnBytes. */ public bool $exceededMaxReturnBytes = false,
        /** True if a public-destination-only request was blocked because the target is not public. Unresolvable hostnames fail as unreachable rather than refused. */ public bool $destinationRefused = false,
        /** True if the transfer stopped after reaching its connection or response timeout. */ public bool $timedOut = false,
        /**
         * True if the request definitely never reached the server (rejected
         * before sending, DNS/proxy resolution failed, or connection/TLS
         * handshake failed). Other failures, including timeouts, may have
         * already reached the server.
         */
        public bool $requestNeverSent = false,
        /**
         * Response headers keyed by lowercase name (a string when sent once,
         * or a list of strings when repeated); empty if no response arrived.
         * For pooled requests (ZanCurl::sendPooled()), this is the only place
         * headers are available.
         *
         * @var array<string, string|list<string>>
         */
        public array $headers = [],
    ) {}

    /** Returns the response header value (or the last value if repeated), or null if absent. */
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
