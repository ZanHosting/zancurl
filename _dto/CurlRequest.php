<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_dto;

use Closure;
use SensitiveParameter;
use SplFileObject;
use ZanHosting\ZanCurl\_enum\CurlRequestType;

/**
 * Represents a single HTTP request accepted by ZanCurl::sendRequest(), packaged
 * so multiple requests can be executed concurrently via ZanCurl::sendPooled().
 */
final readonly class CurlRequest
{
    /**
     * @param array<array-key, mixed>|null $fields
     * @param array<int, mixed> $customOptions
     * @param array<string, string> $customHeaders
     * @param (Closure(string): int)|null $streamCallback Receives each body chunk; return its byte length, or 0 to abort.
     * @param int $maxReturnBytes Ignored if `$streamCallback` is set.
     * @param bool $publicAddressesOnly Defaults to true: resolve, validate, and pin the destination to public IP addresses only (HTTPS on port 443, a DNS hostname, no proxy, no HostConnector). Redirects are never followed in either mode. Pass `publicAddressesOnly: false` by name for an internal service.
     * @param SplFileObject|null $binaryFile Optional file stream used instead of `$binaryPayload` so large binary bodies are not buffered in memory.
     */
    public function __construct(
        /** May contain credentials such as a signed URL or a token in the query string. */ #[SensitiveParameter]
        public string $url,
        public CurlRequestType $requestType = CurlRequestType::GET,
        #[SensitiveParameter] public ?array $fields = null,
        #[SensitiveParameter] public ?string $binaryPayload = null,
        #[SensitiveParameter] public array $customOptions = [],
        #[SensitiveParameter] public array $customHeaders = [],
        public int $maxReturnBytes = 10_000_000,
        public ?Closure $streamCallback = null,
        public bool $publicAddressesOnly = true,
        public ?SplFileObject $binaryFile = null,
    ) {}
}
