<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_dto;

/**
 * Result of validating a public-destination-only request target. `refused` is
 * true when the target is disallowed (not HTTPS on port 443, a literal IP
 * address, or a hostname resolving to a non-public address), and false when
 * the hostname simply could not be resolved.
 *
 * @internal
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

    /** Blocked because the destination is not a public address. */
    public static function refused(string $errorMessage): self
    {
        return new self(
            url: null,
            curlResolveEntry: null,
            errorMessage: $errorMessage,
            refused: true,
        );
    }

    /** Failed because the hostname could not be resolved to any address. */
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
