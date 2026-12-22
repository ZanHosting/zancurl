<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_dto;

/** A request's URL as a HostConnector sends it, and the hostname it keeps as the Host header. */
final readonly class ConnectedUrl
{
    public function __construct(
        public string $url,
        public string $host,
    ) {}
}
