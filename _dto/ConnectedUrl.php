<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_dto;

/**
 * Rewritten request URL used by a HostConnector and the original hostname sent in the Host header.
 *
 * @internal
 */
final readonly class ConnectedUrl
{
    public function __construct(
        public string $url,
        public string $host,
    ) {}
}
