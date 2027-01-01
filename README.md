# zancurl

`zancurl` is an HTTPS-by-default cURL client for PHP with streaming responses, pooled concurrent requests over `curl_multi`, and built-in SSRF protection through public-destination pinning. Use it in PHP services that call external APIs, webhooks, or user-supplied URLs and want safe TLS, DNS, and redirect defaults out of the box. It supports `GET`, `DELETE`, `POST` (multipart, URL-encoded, JSON, and binary), `PATCH` (JSON), and `PUT` (JSON and binary).

By default, every request requires HTTPS with peer and host verification enabled and redirects disabled. Callers can override specific cURL defaults through `$customOptions`.

## Installation

```sh
composer require zanhosting/zancurl
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the extensions `ctype`, `curl`, `filter`, `hash`, and `json`.

## Usage

### Single request

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanCurl\_enum\CurlRequestType;
use ZanHosting\ZanCurl\ZanCurl;

$curl = new ZanCurl();
$response = $curl->sendRequest(
    url: 'https://api.example.com/v1/items',
    requestType: CurlRequestType::POST_JSON,
    fields: ['name' => 'Widget'],
    customHeaders: ['Authorization' => 'Bearer ' . $token],
);

if ($response->isError()) {
    error_log($response->errorMessage);
    return;
}

$status = $response->httpStatusCode;
$body = $response->body;
$contentType = $response->header('content-type');
$maxAge = $response->maxAgeSeconds(); // Cache-Control max-age, or 0
```

### Public-destination pinning

`publicAddressesOnly` is `true` by default, so `ZanCurl` connects only to public destinations. It verifies that the URL uses HTTPS on port 443 with a DNS hostname (not an IP literal), resolves the hostname through `ZanDns`, checks that every resolved address is a global non-multicast IP (for a NAT64 address in `64:ff9b::/96`, the IPv4 address inside it), bypasses proxies, skips `HostConnector` rewrites, and pins the validated IP addresses with `CURLOPT_RESOLVE`. This default protects your service when a URL comes from untrusted or user-supplied input. Redirects are never followed, regardless of this setting. **If you need to call your own service at a private or internal address, explicitly pass `publicAddressesOnly: false`.**

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanCurl\ZanCurl;

$curl = new ZanCurl(cache: $cache);
$response = $curl->sendRequest(
    url: $userSuppliedUrl,
    publicAddressesOnly: true, // default; shown explicitly
);

if ($response->destinationRefused) {
    // Rejected because the destination was not a public HTTPS host.
}

// Explicitly opt out when calling an internal service:
$internal = $curl->sendRequest(
    url: 'https://billing.internal.example/status',
    publicAddressesOnly: false,
);
```

### Pooled concurrent requests

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanCurl\_dto\CurlRequest;
use ZanHosting\ZanCurl\_dto\CurlResponse;
use ZanHosting\ZanCurl\ZanCurl;

$pending = [
    new CurlRequest(url: 'https://example.com/a'),
    new CurlRequest(url: 'https://example.com/b'),
];

ZanCurl::sendPooled(
    atOnce: 4,
    next: static function () use (&$pending): ?CurlRequest {
        return array_shift($pending);
    },
    onResponse: static function (CurlRequest $req, CurlResponse $res): ?CurlRequest {
        // Handle $res; optionally return a follow-up CurlRequest to enqueue first.
        return null;
    },
);
```

### Internal host routing

Call `ZanCurl::connectHostsThrough($connector)` once at startup with a `HostConnector` implementation to route HTTPS requests for specific hostnames to an alternate base URL while preserving the original `Host` header and attaching connector cURL options and headers. Requests with `publicAddressesOnly: true` are never rerouted, though connector headers are still attached for matching hostnames.

### Access tokens for API clients

`_interface\AccessTokenSource` (`accessToken(): ?string`, returning `null` when no credential is available) supplies a bearer credential (either a refreshed access token or a static key) to a client calling an API through `ZanCurl`. `_interface\DroppableAccessTokenSource` extends it with `dropRefused($token)` so an API client can notify the source when a server rejects a token with HTTP 401 before expiration, allowing the source to discard the token and fetch a fresh one instead of reusing it. Any class implementing this interface works with clients built on `zancurl`, such as `zanhosting/zankms`.

## Main components

- `ZanCurl`: Executes single (`sendRequest()`) and pooled (`sendPooled()`) HTTPS requests with public-destination pinning and optional `HostConnector` routing.
- `_dto\CurlRequest` and `_dto\CurlResponse`: Value objects describing outbound requests and structured HTTP responses.
- `_enum\CurlRequestType`: Enum of supported HTTP methods and body encodings.
- `_interface\HostConnector`: Interface for reaching selected hostnames at another base URL, registered with `ZanCurl::connectHostsThrough()`.
- `_interface\AccessTokenSource` and `_interface\DroppableAccessTokenSource`: Interfaces for supplying bearer credentials (static keys or refreshed access tokens) to API clients and letting a client notify the source when a token is rejected with HTTP 401.

## Notes

- `ZanCurl` clears its cURL callbacks after each transfer so long-lived PHP workers don't accumulate reference cycles that hold sockets open.
- `CurlResponse::$requestNeverSent` is `true` only when a request failed before reaching the remote server (such as a destination refusal, DNS failure, connection failure, or TLS handshake error). Timeouts leave it `false`.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
