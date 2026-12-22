<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_interface;

/**
 * Where a process reaches some hostnames instead of their own address:
 * a server that serves those hostnames itself reaches them directly,
 * without going out to the internet and back in (ZanCurl::connectHostsThrough()).
 */
interface HostConnector
{
    /**
     * The base URL (scheme, host and port, no path) an HTTPS request to
     * `$host` on its default port goes to instead, its path and query kept
     * and `$host` sent as its Host header; null to reach it as usual.
     */
    public function baseUrlFor(string $host): ?string;

    /**
     * The cURL options a request it connects is sent with: the client
     * certificate the base URL asks for, the authority its server's
     * certificate chains to, and any TLS version or key exchange groups
     * the connection is held to.
     *
     * @return array<int, int|string>
     */
    public function curlOptions(): array;

    /**
     * The headers every request to a hostname it serves carries, by name,
     * beside and over the request's own: what the server needs to know
     * which of its services the request is for; none when it needs
     * nothing. A request limited to public destinations, which is never
     * connected and reaches the hostname at its own address, carries
     * them too.
     *
     * @return array<string, string>
     */
    public function headers(): array;
}
