# zancurl

`zancurl` is an HTTPS-by-default cURL client for PHP with streaming responses, pooled concurrent requests over `curl_multi`, and built-in SSRF protection through public-destination pinning. Use it in PHP services that call external APIs, webhooks, or user-supplied URLs and want safe TLS, DNS, and redirect defaults out of the box. It supports `GET`, `DELETE`, `POST` (multipart, URL-encoded, JSON, and binary), `PATCH` (JSON), and `PUT` (JSON and binary).

By default, every request requires HTTPS with peer and host verification enabled and redirects disabled. Callers can override specific cURL defaults through `$customOptions`.

## Installation

```sh
composer require zanhosting/zancurl
```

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
    postFields: ['name' => 'Widget'],
    customHeaders: ['Authorization' => 'Bearer ' . $token],
);

if ($response->isError()) {
    error_log($response->errorMessage);
    return;
}

$status = $response->httpStatusCode;
$body = $response->body;
$contentType = $response->header('content-type');
```

### Public-destination pinning

`publicDestinationOnly` is `true` by default, so `ZanCurl` connects only to public destinations. It verifies that the URL uses HTTPS on port 443 with a DNS hostname (not an IP literal), resolves the hostname through `ZanDns`, checks that every resolved address is a global non-multicast IP, bypasses proxies, skips `HostConnector` rewrites, and pins the validated IP addresses with `CURLOPT_RESOLVE`. This default protects your service when a URL comes from untrusted or user-supplied input. Redirects are never followed, regardless of this setting. **If you need to call your own service at a private or internal address, pass `publicDestinationOnly: false` by name.**

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanCurl\ZanCurl;

$curl = new ZanCurl(cache: $cache);
$response = $curl->sendRequest(
    url: $userSuppliedUrl,
    publicDestinationOnly: true, // the default, written out
);

if ($response->destinationRefused) {
    // Rejected because the destination was not a public HTTPS host.
}

// Your own service at an internal address: say so by name.
$internal = $curl->sendRequest(
    url: 'https://billing.internal.example/status',
    publicDestinationOnly: false,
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

Call `ZanCurl::connectHostsThrough($connector)` once at startup with a `HostConnector` implementation to route HTTPS requests for specific hostnames to an alternate base URL while preserving the original `Host` header and attaching connector cURL options and headers. Requests with `publicDestinationOnly: true` are never rerouted, though connector headers are still attached for matching hostnames.

### Access tokens for API clients

`_interface\AccessTokenSource` (`accessToken(): ?string`, returning `null` when no credential is available) supplies a bearer credential (either a refreshed access token or a static key) to a program calling an API through `ZanCurl`. `_interface\DroppableAccessTokenSource` extends it with `dropRefused($token)` so an API client can tell the source when a server rejects a token with HTTP 401 before it expires, allowing the source to forget the token and fetch a new one instead of reusing it. Any class of your own that implements the interface works with clients built on `zancurl`, such as `zanhosting/zankms`.

## Main components

- `ZanCurl`: Executes single (`sendRequest()`) and pooled (`sendPooled()`) HTTPS requests with public-destination pinning and optional `HostConnector` routing.
- `_dto\CurlRequest` and `_dto\CurlResponse`: Value objects describing outbound requests and structured HTTP responses.
- `_enum\CurlRequestType`: Enum of supported HTTP methods and body encodings.
- `_interface\AccessTokenSource` and `_interface\DroppableAccessTokenSource`: Interfaces for supplying bearer credentials (static keys or refreshed access tokens) to API clients and letting a client notify the source when a token is rejected with HTTP 401.

## Notes

- `ZanCurl::send()` and `release()` explicitly clear cURL callbacks after each transfer so long-lived PHP workers don't accumulate reference cycles that hold sockets open.
- `CurlResponse::$requestNeverSent` is `true` only when a request failed before reaching the remote server (such as a destination refusal, DNS failure, connection failure, or TLS handshake error). Timeouts leave it `false`.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
