<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_dto;

/**
 * Where a request limited to public destinations goes, or why it is not
 * sent: `refused` when the destination is not a public one (not https
 * on port 443, an address in place of a hostname, a hostname that
 * resolves to an address that is not public), false when its hostname
 * could not be resolved.
 */
final readonly class PublicDestinationOptions
{
    private function __construct(
        public ?string $url,
        public ?string $curlResolveEntry,
        public ?string $errorMessage,
        public bool $refused,
    ) {}

    public static function success(
        string $url,
        string $curlResolveEntry,
    ): self {
        return new self(
            url: $url,
            curlResolveEntry: $curlResolveEntry,
            errorMessage: null,
            refused: false,
        );
    }

    /** Not sent: the destination is not a public one. */
    public static function refused(string $errorMessage): self
    {
        return new self(
            url: null,
            curlResolveEntry: null,
            errorMessage: $errorMessage,
            refused: true,
        );
    }

    /** Not sent: its hostname could not be resolved to any address. */
    public static function unresolved(string $errorMessage): self
    {
        return new self(
            url: null,
            curlResolveEntry: null,
            errorMessage: $errorMessage,
            refused: false,
        );
    }
}
