<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_interface;

/**
 * Overrides how this process reaches selected hostnames so requests to hosts
 * served locally connect directly instead of round-tripping through the
 * internet (registered with ZanCurl::connectHostsThrough()).
 */
interface HostConnector
{
    /**
     * Returns the base URL (scheme, host, and port—no path) used instead of
     * connecting to `$host` on default HTTPS port 443, keeping the path, query,
     * and original Host header; returns null to connect normally.
     */
    public function baseUrlFor(string $host): ?string;

    /**
     * Returns cURL options applied to a connected request to `$host` (client
     * certificate, CA bundle, and any required TLS version or key-exchange
     * constraints).
     *
     * @return array<int, int|string>
     */
    public function curlOptions(string $host): array;

    /**
     * Returns headers added to every request targeting `$host` when it is a
     * managed hostname (overriding matching caller headers), including
     * public-destination-only requests that still route directly to the host's
     * public IP address. A public-destination-only request asks this before
     * baseUrlFor(), so `$host` may be one this connector does not manage; what
     * it returns is then not added.
     *
     * @return array<string, string>
     */
    public function headers(string $host): array;
}
