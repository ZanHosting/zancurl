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
     * Returns cURL options applied to connected requests (client certificate,
     * CA bundle, and any required TLS version or key-exchange constraints).
     *
     * @return array<int, int|string>
     */
    public function curlOptions(): array;

    /**
     * Returns headers added to every request targeting a managed hostname
     * (overriding matching caller headers), including public-destination-only
     * requests that still route directly to the host's public IP address.
     *
     * @return array<string, string>
     */
    public function headers(): array;
}
