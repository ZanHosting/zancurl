<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_dto;

use Closure;
use SensitiveParameter;
use SplFileObject;
use ZanHosting\ZanCurl\_enum\CurlRequestType;

/**
 * One request ZanCurl sends, as ZanCurl::sendRequest() takes it: kept
 * whole so several can be sent at once (ZanCurl::sendPooled()).
 */
final readonly class CurlRequest
{
    /**
     * @param array<array-key, mixed>|null $postFields
     * @param array<int, mixed> $customOptions
     * @param array<string, string> $customHeaders
     * @param (Closure(string): int)|null $streamCallback Handed each chunk; returns its length, or zero to stop.
     * @param int $maxReturnBytes Ignored if `$streamCallback` is set.
     * @param bool $publicDestinationOnly True unless false is passed: resolve, validate, and pin the destination to public IP addresses only (HTTPS on port 443, a DNS name, no proxy, no HostConnector). Redirects are never followed, in either setting. Pass false by name for a service at an internal address.
     * @param SplFileObject|null $binaryFile For a binary request in place of `$binaryPayload`: its bytes are read from the file's start as curl sends them, so a large body is never held whole.
     */
    public function __construct(
        /** May hold a credential, such as a signed address or a token in its query. */ #[SensitiveParameter]
        public string $url,
        public CurlRequestType $requestType = CurlRequestType::GET,
        public ?array $postFields = null,
        public ?string $binaryPayload = null,
        public array $customOptions = [],
        public array $customHeaders = [],
        public int $maxReturnBytes = 10_000_000,
        public ?Closure $streamCallback = null,
        public bool $publicDestinationOnly = true,
        public ?SplFileObject $binaryFile = null,
    ) {}
}
