<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl;

use Closure;
use CurlHandle;
use InvalidArgumentException;
use RuntimeException;
use SensitiveParameter;
use Uri\InvalidUriException;
use Uri\Rfc3986\Uri;
use ZanHosting\ZanCache\_interface\ZanCache;
use ZanHosting\ZanCache\ZanCacheDetector;
use ZanHosting\ZanCurl\_dto\ConnectedUrl;
use ZanHosting\ZanCurl\_dto\CurlRequest;
use ZanHosting\ZanCurl\_dto\CurlResponse;
use ZanHosting\ZanCurl\_dto\PublicDestinationOptions;
use ZanHosting\ZanCurl\_enum\CurlRequestType;
use ZanHosting\ZanCurl\_interface\HostConnector;
use ZanHosting\ZanDns\ZanDns;
use function array_replace;
use function array_shift;
use function count;
use function curl_errno;
use function curl_error;
use function curl_exec;
use function curl_getinfo;
use function curl_init;
use function curl_multi_add_handle;
use function curl_multi_close;
use function curl_multi_exec;
use function curl_multi_info_read;
use function curl_multi_init;
use function curl_multi_remove_handle;
use function curl_multi_select;
use function curl_reset;
use function curl_setopt_array;
use function curl_strerror;
use function explode;
use function filter_var;
use function http_build_query;
use function implode;
use function inet_ntop;
use function inet_pton;
use function is_array;
use function is_int;
use function is_string;
use function json_encode;
use function max;
use function microtime;
use function min;
use function ord;
use function rtrim;
use function spl_object_id;
use function str_contains;
use function str_starts_with;
use function stripos;
use function strlen;
use function strtolower;
use function substr;
use function trim;
use function ucfirst;
use const CURLE_COULDNT_CONNECT;
use const CURLE_COULDNT_RESOLVE_HOST;
use const CURLE_COULDNT_RESOLVE_PROXY;
use const CURLE_OK;
use const CURLE_OPERATION_TIMEDOUT;
use const CURLE_SSL_CACERT;
use const CURLE_SSL_CONNECT_ERROR;
use const CURLINFO_RESPONSE_CODE;
use const CURLOPT_AUTOREFERER;
use const CURLOPT_CONNECTTIMEOUT;
use const CURLOPT_CONNECTTIMEOUT_MS;
use const CURLOPT_CUSTOMREQUEST;
use const CURLOPT_ENCODING;
use const CURLOPT_FOLLOWLOCATION;
use const CURLOPT_HEADERFUNCTION;
use const CURLOPT_HTTPGET;
use const CURLOPT_HTTPHEADER;
use const CURLOPT_INFILESIZE;
use const CURLOPT_MAXREDIRS;
use const CURLOPT_POST;
use const CURLOPT_POSTFIELDS;
use const CURLOPT_PRE_PROXY;
use const CURLOPT_PROTOCOLS;
use const CURLOPT_PROXY;
use const CURLOPT_READFUNCTION;
use const CURLOPT_REDIR_PROTOCOLS;
use const CURLOPT_RESOLVE;
use const CURLOPT_RETURNTRANSFER;
use const CURLOPT_SSL_VERIFYHOST;
use const CURLOPT_SSL_VERIFYPEER;
use const CURLOPT_TIMEOUT;
use const CURLOPT_TIMEOUT_MS;
use const CURLOPT_UPLOAD;
use const CURLOPT_URL;
use const CURLOPT_USERAGENT;
use const CURLOPT_WRITEFUNCTION;
use const CURLOPT_XFERINFOFUNCTION;
use const CURLPROTO_HTTPS;
use const FILTER_FLAG_GLOBAL_RANGE;
use const FILTER_VALIDATE_IP;
use const FILTER_VALIDATE_URL;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;

/**
 * Sends HTTP requests using the cURL extension: GET, DELETE, POST (multipart,
 * urlencoded, JSON, binary), and JSON/binary PATCH and PUT, with support for
 * custom headers and cURL options. Defaults to verified HTTPS with redirects
 * disabled; callers may allow HTTP, redirects, or unverified TLS via
 * customOptions. Public-destination-only requests resolve the hostname
 * themselves and cache the validated addresses in the provided cache (or the
 * one returned by ZanCacheDetector).
 * Usage:
 *  - $curl = new ZanCurl();
 *  - $response = $curl->sendRequest($url, $requestType, $fields);
 */
class ZanCurl
{
    private const int PUBLIC_DNS_CACHE_MIN_SEC = 30;
    private const int PUBLIC_DNS_CACHE_MAX_SEC = 600;
    /** Keyed by hostname only so query strings (which may hold signed URLs or tokens) are never cached. */
    private const string PUBLIC_DESTINATION_CACHE_PREFIX = 'ZanCURL:public-destination:v2:';
    /** 64:ff9b::/96 (RFC 6052): the IPv4 address follows these twelve bytes. */
    private const string NAT64_PREFIX = "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00";

    private array $returnHeaders = [];
    private int $maxReturnBytes;
    private int $returnBytes = 0;
    private bool $reachedMaxReturnBytes = false;
    private string $responseBody = '';
    private ?Closure $streamCallback = null;

    private CurlHandle $curl;

    /** Connector used to reach locally served hostnames; null until connectHostsThrough() is called. */
    private static ?HostConnector $hostConnector = null;

    public function __construct(
        private ?ZanCache $cache = null,
    ) {
        $curl = curl_init();
        if ($curl === false) {
            throw new RuntimeException(message: 'failed to init curl');
        }
        $this->curl = $curl;
    }

    /**
     * Routes HTTPS requests for hostnames matched by `$connector` to the
     * connector's target address while keeping the original hostname in the
     * Host header, so locally served sites connect directly with the
     * connector's certificates. Call once at startup. Public-destination-only
     * requests bypass the connector.
     */
    public static function connectHostsThrough(HostConnector $connector): void
    {
        self::$hostConnector = $connector;
    }

    /**
     * @param string $url
     * @param CurlRequestType $requestType
     * @param array|null $fields
     * @param string|null $binaryPayload
     * @param array $customOptions
     * @param array $customHeaders
     * @param callable|null $streamCallback Must return received bytes or zero
     *     to stop streaming.
     * @param int $maxReturnBytes Ignored if $streamCallback is set.
     * @param bool $publicAddressesOnly Defaults to true: resolve, validate,
     *     and pin the destination to public IP addresses only (HTTPS on port
     *     443, a DNS hostname, no proxy, no HostConnector). Redirects are
     *     never followed in either mode. Pass false explicitly for internal
     *     services. Blocked destinations set
     *     CurlResponse::$destinationRefused.
     *
     * @return CurlResponse
     */
    public function sendRequest(
        #[SensitiveParameter] string $url,
        CurlRequestType $requestType = CurlRequestType::GET,
        #[SensitiveParameter] ?array $fields = null,
        #[SensitiveParameter] ?string $binaryPayload = null,
        #[SensitiveParameter] array $customOptions = [],
        #[SensitiveParameter] array $customHeaders = [],
        int $maxReturnBytes = 10_000_000,
        ?callable $streamCallback = null,
        bool $publicAddressesOnly = true,
    ): CurlResponse {
        return $this->send(
            request: new CurlRequest(
                url: $url,
                requestType: $requestType,
                fields: $fields,
                binaryPayload: $binaryPayload,
                customOptions: $customOptions,
                customHeaders: $customHeaders,
                maxReturnBytes: $maxReturnBytes,
                streamCallback: $streamCallback === null
                    ? null
                    : $streamCallback(...),
                publicAddressesOnly: $publicAddressesOnly,
            ),
        );
    }

    /** Sends `$request` synchronously and returns its response. */
    public function send(#[SensitiveParameter] CurlRequest $request): CurlResponse
    {
        $refused = $this->prepare(request: $request);
        if ($refused !== null) {
            return $refused;
        }
        try {
            $exec = curl_exec(handle: $this->curl);
            $response = $this->responseOf(
                curlError: $exec === false
                    ? curl_error(handle: $this->curl)
                    : null,
                curlErrorCode: $exec === false
                    ? curl_errno(handle: $this->curl)
                    : CURLE_OK,
                returned: is_string(value: $exec) ? $exec : null,
            );
        } finally {
            // A throwing callback aborts curl_exec(); let the exception propagate after releasing callbacks.
            $this->release();
        }
        return $response;
    }

    /**
     * Runs requests returned by `$next` concurrently, up to `$atOnce` in
     * flight at a time. As each completes, `$onResponse` receives the request
     * and response and may return a follow-up request to prioritize ahead of
     * `$next` (even after `$next` returns null, such as retrying without an
     * unsupported field). Each request uses its own cURL handle; `$cache` is
     * used for public-destination DNS validation.
     *
     * @param Closure(): ?CurlRequest $next
     * @param Closure(CurlRequest, CurlResponse): ?CurlRequest $onResponse
     */
    public static function sendPooled(
        int $atOnce,
        Closure $next,
        Closure $onResponse,
        ?ZanCache $cache = null,
    ): void {
        $multi = curl_multi_init();
        /** @var array<int, self> $sending Keyed by cURL handle object id. */
        $sending = [];
        /** @var array<int, CurlRequest> $requests Keyed by cURL handle object id. */
        $requests = [];
        $exhausted = false;
        /** @var list<CurlRequest> $followUps Follow-up requests returned by `$onResponse`, sent first. */
        $followUps = [];
        $fill = static function () use (
            &$sending,
            &$requests,
            &$exhausted,
            &$followUps,
            $multi,
            $next,
            $onResponse,
            $atOnce,
            $cache,
        ): void {
            while (count(value: $sending) < $atOnce) {
                $request = array_shift(array: $followUps);
                if ($request === null && !$exhausted) {
                    $request = $next();
                    $exhausted = $request === null;
                }
                if ($request === null) {
                    return;
                }
                $zanCurl = new self(cache: $cache);
                $refused = $zanCurl->prepare(request: $request);
                if ($refused !== null) {
                    $followUp = $onResponse($request, $refused);
                    if ($followUp !== null) {
                        $followUps[] = $followUp;
                    }
                    continue;
                }
                $id = spl_object_id(object: $zanCurl->curl);
                $sending[$id] = $zanCurl;
                $requests[$id] = $request;
                curl_multi_add_handle(
                    multi_handle: $multi,
                    handle: $zanCurl->curl,
                );
            }
        };
        $fill();
        while ($sending !== []) {
            curl_multi_exec(multi_handle: $multi, still_running: $running);
            while (
                ($done = curl_multi_info_read(multi_handle: $multi))
                !== false
            ) {
                $handle = $done['handle'];
                $id = spl_object_id(object: $handle);
                curl_multi_remove_handle(multi_handle: $multi, handle: $handle);
                $result = $done['result'];
                $response = $sending[$id]->responseOf(
                    curlError: $result === CURLE_OK
                        ? null
                        : curl_strerror(
                            error_code: $result,
                        ),
                    curlErrorCode: $result,
                    returned: null,
                );
                $sending[$id]->release();
                $request = $requests[$id];
                unset($sending[$id], $requests[$id]);
                $followUp = $onResponse($request, $response);
                if ($followUp !== null) {
                    $followUps[] = $followUp;
                }
                $fill();
            }
            if ($sending !== [] && $running > 0) {
                curl_multi_select(multi_handle: $multi, timeout: 1.0);
            }
        }
        curl_multi_close(multi_handle: $multi);
    }

    /**
     * Configures this handle for `$request`, clearing previous state. Returns
     * an error CurlResponse if the request is rejected before sending.
     */
    private function prepare(
        #[SensitiveParameter] CurlRequest $request,
    ): ?CurlResponse {
        $url = $request->url;
        $requestType = $request->requestType;
        $fields = $request->fields;
        $binaryPayload = $request->binaryPayload;
        $publicAddressesOnly = $request->publicAddressesOnly;
        // Used only if the request is rejected locally before anything is sent.
        $curlResponse = new CurlResponse(requestNeverSent: true);
        $this->streamCallback = $request->streamCallback;
        $this->maxReturnBytes = $request->maxReturnBytes;
        $this->clearPreviousResponse();
        $headers = [];

        if (
            !$publicAddressesOnly
            && !filter_var(value: $url, filter: FILTER_VALIDATE_URL)
        ) {
            $curlResponse->errorMessage = 'The URL provided is not valid.';
            return $curlResponse;
        }

        $sendsBytes =
            $requestType === CurlRequestType::POST_BINARY
            || $requestType === CurlRequestType::PUT_BINARY;
        $binaryFile = $request->binaryFile;
        if ($sendsBytes && $binaryPayload === null && $binaryFile === null) {
            $curlResponse->errorMessage = 'Binary payload is required for a binary request.';
            return $curlResponse;
        }

        $sendsFields =
            !$sendsBytes
            && $requestType !== CurlRequestType::GET
            && $requestType !== CurlRequestType::DELETE;
        if ($fields === null && $sendsFields) {
            $curlResponse->errorMessage = 'Fields are required for this request type.';
            return $curlResponse;
        }

        // Default options
        $options = [
            CURLOPT_RETURNTRANSFER => false, // Returns via the write function.
            CURLOPT_WRITEFUNCTION => $this->customWriteFunction(...),
            CURLOPT_USERAGENT => 'ZanCurl/1.0',
            CURLOPT_HEADERFUNCTION => $this->saveReturnHeader(...),
            CURLOPT_TIMEOUT => 20,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 5,
            CURLOPT_AUTOREFERER => false,
            CURLOPT_ENCODING => '',
        ];

        $isPost =
            $requestType !== CurlRequestType::GET
            && $requestType !== CurlRequestType::DELETE;
        if ($isPost) {
            $options[CURLOPT_POST] = true;
        }

        switch ($requestType) {
            case CurlRequestType::GET:
                $options[CURLOPT_HTTPGET] = true;
                break;
            case CurlRequestType::POST_MULTIPART:
                $headers[] = 'Content-Type: multipart/form-data';
                $options[CURLOPT_POSTFIELDS] = $fields;
                break;
            case CurlRequestType::POST_URLENCODED:
                $headers[] = 'Content-Type: application/x-www-form-urlencoded';
                $options[CURLOPT_POSTFIELDS] = http_build_query(
                    data: $fields,
                    arg_separator: '&',
                );
                break;
            case CurlRequestType::PATCH_JSON:
            case CurlRequestType::PUT_JSON:
            case CurlRequestType::POST_JSON:
                $headers[] = 'Content-Type: application/json';
                $options[CURLOPT_POSTFIELDS] = json_encode(
                    value: $fields,
                    flags: JSON_UNESCAPED_SLASHES
                        | JSON_UNESCAPED_UNICODE
                        | JSON_INVALID_UTF8_SUBSTITUTE,
                );
                break;
            case CurlRequestType::POST_BINARY:
            case CurlRequestType::PUT_BINARY:
                $headers[] = 'Content-Type: application/octet-stream';
                if ($binaryFile === null) {
                    $options[CURLOPT_POSTFIELDS] = $binaryPayload;
                    break;
                }
                // Stream the file in chunks with a known length instead of chunked encoding.
                // PHP's curl extension has no POST length option, so send it as an upload with a custom method.
                $binaryFile->rewind();
                unset($options[CURLOPT_POST]);
                $options[CURLOPT_UPLOAD] = true;
                $options[CURLOPT_INFILESIZE] = $binaryFile->fstat()['size'];
                $options[CURLOPT_CUSTOMREQUEST] = 'POST';
                $options[CURLOPT_READFUNCTION] = static function (
                    CurlHandle $curl,
                    mixed $stream,
                    int $length,
                ) use ($binaryFile): string {
                    // Returning an empty string tells cURL the upload body is complete.
                    $read = $binaryFile->eof()
                        ? false
                        : $binaryFile->fread(
                            length: $length,
                        );
                    return $read === false ? '' : $read;
                };
                break;
            case CurlRequestType::DELETE:
                // No body; method is set via CURLOPT_CUSTOMREQUEST below.
                break;
        }
        // Methods without a dedicated cURL option use CURLOPT_CUSTOMREQUEST.
        $method = match ($requestType) {
            CurlRequestType::PATCH_JSON => 'PATCH',
            CurlRequestType::PUT_JSON, CurlRequestType::PUT_BINARY => 'PUT',
            CurlRequestType::DELETE => 'DELETE',
            default => null,
        };
        if ($method !== null) {
            $options[CURLOPT_CUSTOMREQUEST] = $method;
        }

        $connector = self::$hostConnector;
        $connected = $connector === null || $publicAddressesOnly
            ? null
            : $this->connectedUrl(
                url: $url,
                connector: $connector,
            );
        if ($connected !== null) {
            $headers[] = 'Host: ' . $connected->host;
        }
        $options[CURLOPT_URL] = $connected->url ?? $url;
        // Attach connector headers (overriding caller headers) for any managed hostname,
        // including public-destination-only requests that route to the public IP address.
        $connectorHeaders = match (true) {
            $connected !== null => $connector->headers(host: $connected->host),
            $connector !== null && $publicAddressesOnly => self::headersIfServed(url: $url, connector: $connector),
            default => [],
        };
        $options[CURLOPT_HTTPHEADER] = $this->buildCurlHeaders(
            defaultHeaders: $headers,
            customHeaders: array_replace(
                $request->customHeaders,
                $connectorHeaders,
            ),
        );
        $options = array_replace($options, $request->customOptions);
        if ($connected !== null) {
            $options = array_replace($options, $connector->curlOptions(host: $connected->host));
        }

        if ($publicAddressesOnly) {
            $connectSeconds = self::limitSeconds(
                options: $options,
                seconds: CURLOPT_CONNECTTIMEOUT,
                milliseconds: CURLOPT_CONNECTTIMEOUT_MS,
            );
            $totalSeconds = self::limitSeconds(
                options: $options,
                seconds: CURLOPT_TIMEOUT,
                milliseconds: CURLOPT_TIMEOUT_MS,
            );
            // Zero is cURL's "not set": 300 s to connect, and no total limit.
            $connectSeconds = $connectSeconds > 0 ? $connectSeconds : 300.0;
            $lookupSeconds = $totalSeconds > 0 ? min($connectSeconds, $totalSeconds) : $connectSeconds;
            $asked = microtime(as_float: true);
            $publicOptions = $this->publicDestinationOptions(url: $url, answerBy: $asked + $lookupSeconds);
            if ($publicOptions->errorMessage !== null) {
                $curlResponse->errorMessage =
                    'Public destination '
                    . $publicOptions->errorMessage;
                $curlResponse->destinationRefused = $publicOptions->refused;
                return $curlResponse;
            }
            $options[CURLOPT_URL] = $publicOptions->url;
            $options[CURLOPT_FOLLOWLOCATION] = false;
            $options[CURLOPT_PROXY] = '';
            $options[CURLOPT_PRE_PROXY] = '';
            $options[CURLOPT_RESOLVE] = [$publicOptions->curlResolveEntry];
            // Both limits count the lookup: cURL gets what is left of them.
            $spent = microtime(as_float: true) - $asked;
            unset($options[CURLOPT_CONNECTTIMEOUT], $options[CURLOPT_TIMEOUT]);
            $options[CURLOPT_CONNECTTIMEOUT_MS] = max(1, (int)(($connectSeconds - $spent) * 1000));
            $options[CURLOPT_TIMEOUT_MS] = $totalSeconds > 0
                ? max(1, (int)(($totalSeconds - $spent) * 1000))
                : 0;
        }

        if (!curl_setopt_array(handle: $this->curl, options: $options)) {
            $curlResponse->errorMessage =
                'Failed to set cURL options: '
                . curl_error(
                    handle: $this->curl,
                );
            return $curlResponse;
        }
        return null;
    }

    /**
     * A time limit as `$options` set it, in seconds; the later of its two
     * spellings wins, as cURL applies them.
     *
     * @param array<int, mixed> $options
     */
    private static function limitSeconds(array $options, int $seconds, int $milliseconds): float
    {
        $limit = 0.0;
        foreach ($options as $option => $value) {
            if ($option === $seconds) {
                $limit = (float)$value;
            } elseif ($option === $milliseconds) {
                $limit = (float)$value / 1000;
            }
        }
        return $limit;
    }

    /**
     * Builds a CurlResponse for the completed transfer using `$curlError` and
     * `$curlErrorCode` on failure, or `$returned` when cURL returned the body directly.
     */
    private function responseOf(
        ?string $curlError,
        int $curlErrorCode,
        ?string $returned,
    ): CurlResponse {
        $curlResponse = new CurlResponse();
        // Preserve headers received even if the transfer failed partway through the body.
        $curlResponse->headers = $this->returnHeaders;
        if ($curlError !== null) {
            $curlResponse->timedOut =
                $curlErrorCode
                === CURLE_OPERATION_TIMEDOUT;
            // Only errors before sending guarantee the server never received the request; timeouts may happen after send.
            $curlResponse->requestNeverSent = match ($curlErrorCode) {
                CURLE_COULDNT_RESOLVE_PROXY,
                CURLE_COULDNT_RESOLVE_HOST,
                CURLE_COULDNT_CONNECT,
                CURLE_SSL_CONNECT_ERROR,
                // Value 60 (libcurl's CURLE_PEER_FAILED_VERIFICATION) under the only constant name PHP exposes.
                CURLE_SSL_CACERT,
                    => true,
                default => false,
            };
            $curlResponse->exceededMaxReturnBytes = $this->reachedMaxReturnBytes;
            $curlResponse->errorMessage = $this->reachedMaxReturnBytes
                ? 'Response body exceeded max size.'
                : 'cURL error: '
                . $curlError;
            return $curlResponse;
        }
        if ($returned !== null) {
            $this->responseBody = $returned;
        }

        $responseHTTPCode = curl_getinfo(
            handle: $this->curl,
            option: CURLINFO_RESPONSE_CODE,
        );
        if ($responseHTTPCode >= 500) {
            $curlResponse->errorMessage =
                'Server error: HTTP '
                . $responseHTTPCode;
        }

        $curlResponse->httpStatusCode = $responseHTTPCode;
        $curlResponse->body = $this->responseBody;
        return $curlResponse;
    }

    /**
     * The headers `$connector` adds for `$url`'s hostname, if it manages that
     * hostname, regardless of scheme or port. The headers are asked for first:
     * most connectors add none, and then nothing is looked up.
     *
     * @return array<string, string>
     */
    private static function headersIfServed(
        #[SensitiveParameter] string $url,
        HostConnector $connector,
    ): array {
        try {
            $host = new Uri($url)->getHost();
        } catch (InvalidUriException) {
            return [];
        }
        if ($host === null) {
            return [];
        }
        $headers = $connector->headers(host: $host);
        return $headers !== [] && $connector->baseUrlFor(host: $host) !== null ? $headers : [];
    }

    /**
     * Rewrites an HTTPS default-port URL to go through `$connector` while
     * preserving the path, query, and Host header. Returns null if the URL
     * is not eligible or the connector does not manage the host.
     */
    private function connectedUrl(
        #[SensitiveParameter] string $url,
        HostConnector $connector,
    ): ?ConnectedUrl {
        try {
            $uri = new Uri($url);
        } catch (InvalidUriException) {
            return null;
        }
        $host = $uri->getHost();
        $port = $uri->getPort();
        if (
            $uri->getScheme() !== 'https'
            || $host === null
            || (
                $port !== null
                && $port !== 443
            )
        ) {
            return null;
        }
        $baseUrl = $connector->baseUrlFor(host: $host);
        if ($baseUrl === null) {
            return null;
        }
        $query = $uri->getQuery();
        return new ConnectedUrl(
            url: $baseUrl
                . $uri->getPath()
                . (
                    $query === null
                        ? ''
                        : '?'
                        . $query
                ),
            host: $host,
        );
    }

    /**
     * Validates a public-destination-only URL (HTTPS on port 443, hostname
     * rather than IP literal) and resolves it to pinned public IP addresses.
     * Results are cached by hostname only so signed URLs or tokens in query
     * strings are never stored, and the normalized URL is sent with that
     * hostname pinned in cURL. A lookup stops at `$answerBy`.
     */
    private function publicDestinationOptions(
        #[SensitiveParameter] string $url,
        float $answerBy,
    ): PublicDestinationOptions {
        try {
            $uri = new Uri($url);
        } catch (InvalidUriException) {
            return PublicDestinationOptions::refused(
                errorMessage: 'URI syntax is malformed.',
            );
        }

        $scheme = $uri->getScheme();
        $host = $uri->getHost();
        if ($scheme !== 'https') {
            return PublicDestinationOptions::refused(
                errorMessage: 'must use HTTPS.',
            );
        }
        if ($host === null || $host === '') {
            return PublicDestinationOptions::refused(
                errorMessage: 'must include a hostname.',
            );
        }
        $port = $uri->getPort();
        if ($port !== null && $port !== 443) {
            return PublicDestinationOptions::refused(
                errorMessage: 'may only use port 443.',
            );
        }
        // Strip brackets around IPv6 literals before validating.
        $address = trim(string: $host, characters: '[]');
        if (filter_var(value: $address, filter: FILTER_VALIDATE_IP) !== false) {
            return PublicDestinationOptions::refused(
                errorMessage: 'requires a valid DNS hostname.',
            );
        }

        $cacheKey = self::PUBLIC_DESTINATION_CACHE_PREFIX . $host;
        // Lazily detect a cache on the first public-destination request if none was provided.
        $this->cache ??= ZanCacheDetector::detect();
        /** @var string|null $cachedResolveEntry */
        $cachedResolveEntry = $this->cache->get(key: $cacheKey);
        if ($cachedResolveEntry !== null) {
            return PublicDestinationOptions::success(
                url: $uri->toString(),
                curlResolveEntry: $cachedResolveEntry,
            );
        }

        $resolved = new ZanDns(cache: $this->cache)->addresses(hostname: $host, answerBy: $answerBy);
        if ($resolved->failure !== null) {
            return PublicDestinationOptions::unresolved(
                errorMessage: $resolved->failure,
            );
        }

        $curlAddresses = [];
        $cacheTtl = min(self::PUBLIC_DNS_CACHE_MAX_SEC, $resolved->ttl);
        foreach ($resolved->addresses as $resolvedAddress) {
            $address = $resolvedAddress->address;
            $binary = inet_pton($address);
            // A network that reaches IPv4 through NAT64 connects to the IPv4 address at the end.
            $reached = $binary !== false && str_starts_with(haystack: $binary, needle: self::NAT64_PREFIX)
                ? substr(string: $binary, offset: strlen(self::NAT64_PREFIX))
                : $binary;
            $invalidIp =
                $reached === false
                || filter_var(
                    value: inet_ntop($reached),
                    filter: FILTER_VALIDATE_IP,
                    options: FILTER_FLAG_GLOBAL_RANGE,
                ) === false;
            if ($invalidIp) {
                return PublicDestinationOptions::refused(
                    errorMessage: 'DNS answer is an invalid IP.',
                );
            }

            $firstByte = ord($reached[0]);
            $isIpv6 = strlen($reached) === 16;
            if ($isIpv6 ? $firstByte === 255 : $firstByte >= 224 && $firstByte <= 239) {
                return PublicDestinationOptions::refused(
                    errorMessage: 'DNS answer is a multicast address.',
                );
            }
            // All public IPv6 addresses are in 2000::/3, and the filter above lets a few others through.
            if ($isIpv6 && ($firstByte & 0b1110_0000) !== 0b0010_0000) {
                return PublicDestinationOptions::refused(
                    errorMessage: 'DNS answer is an invalid IP.',
                );
            }

            $curlAddress = $resolvedAddress->family === 6
                ? '[' . $address . ']'
                : $address;
            $curlAddresses[$curlAddress] = $curlAddress;
        }
        if ($curlAddresses === []) {
            return PublicDestinationOptions::unresolved(
                errorMessage: 'DNS lookup returned no usable A or AAAA answers.',
            );
        }

        $curlResolveEntry =
            $host
            . ':443:'
            . implode(
                separator: ',',
                array: $curlAddresses,
            );
        $cacheTtl = max(
            self::PUBLIC_DNS_CACHE_MIN_SEC,
            min(self::PUBLIC_DNS_CACHE_MAX_SEC, $cacheTtl),
        );
        $this->cache->set(
            key: $cacheKey,
            value: $curlResolveEntry,
            ttl: $cacheTtl,
        );
        return PublicDestinationOptions::success(
            url: $uri->toString(),
            curlResolveEntry: $curlResolveEntry,
        );
    }

    /**
     * Build the final headers array for the cURL request,
     * merging default headers with any custom headers.
     *
     * @param array $defaultHeaders
     * @param array $customHeaders
     *
     * @return array
     */
    private function buildCurlHeaders(
        array $defaultHeaders,
        #[SensitiveParameter] array $customHeaders,
    ): array {
        $custom = [];
        foreach ($customHeaders as $key => $value) {
            // Allow both ["Header: value"] and ["Header" => "value"]
            if (is_int(value: $key)) {
                $custom[] = $value;
            } else {
                $custom[] = $key . ': ' . $value;
            }
        }
        return $this->mergeHeaders(defaults: $defaultHeaders, custom: $custom);
    }

    /**
     * Merge default headers with user-supplied headers.
     * User headers override defaults if keys match (case-insensitive).
     *
     * @param array $defaults
     * @param array $custom
     *
     * @return array
     */
    private function mergeHeaders(array $defaults, #[SensitiveParameter] array $custom): array
    {
        $normalized = [];

        // Normalize defaults, then merge/override with custom: both are
        // read the same way, and custom comes second so it wins.
        foreach ([$defaults, $custom] as $headers) {
            foreach ($headers as $key => $value) {
                if (is_int(value: $key)) {
                    if (!str_contains(haystack: $value, needle: ':')) {
                        throw new InvalidArgumentException(
                            message: 'Header string must contain a colon.',
                        );
                    }
                    [$name, $val] = explode(
                        separator: ':',
                        string: $value,
                        limit: 2,
                    );
                    $normalized[strtolower(string: trim(string: $name))] =
                        trim(
                            string: $val,
                        );
                } else {
                    $normalized[strtolower(string: $key)] = $value;
                }
            }
        }

        // Rebuild into ["Header: value"] format
        $merged = [];
        foreach ($normalized as $name => $val) {
            $merged[] = ucfirst(string: $name) . ': ' . $val;
        }

        return $merged;
    }

    /**
     * Header callback for CURLOPT_HEADERFUNCTION.
     * Called once per header line by libcurl: function($ch, string
     * $headerLine): int The callback must return the number of bytes
     * processed. This implementation parses "Name: value" headers into
     * $this->returnHeaders and preserves the last seen status line under
     * 'status-line'.
     *
     * @param CurlHandle $curl The cURL handle (provided by libcurl).
     * @param string $header One header line including CRLF.
     *
     * @return int Number of bytes processed (strlen($header)).
     */
    private function saveReturnHeader(CurlHandle $curl, string $header): int
    {
        // Must return the number of bytes processed.
        $len = strlen(string: $header);

        // Trim CRLF for parsing; ignore empty lines.
        $trimmed = rtrim(string: $header, characters: "\r\n");
        if ($trimmed === '') {
            return $len;
        }

        // Status line (e.g. "HTTP/1.1 200 OK")
        if (stripos(haystack: $trimmed, needle: 'HTTP/') === 0) {
            $this->returnHeaders['status-line'] = $trimmed;
            return $len;
        }

        // Parse "Name: value" style headers
        $parts = explode(separator: ':', string: $trimmed, limit: 2);
        if (count(value: $parts) === 2) {
            $name = strtolower(string: trim(string: $parts[0]));
            $value = trim(string: $parts[1]);

            if (isset($this->returnHeaders[$name])) {
                // If already present, coerce to array to hold multiple values.
                if (is_array(value: $this->returnHeaders[$name])) {
                    $this->returnHeaders[$name][] = $value;
                } else {
                    $this->returnHeaders[$name] = [
                        $this->returnHeaders[$name],
                        $value,
                    ];
                }
            } else {
                $this->returnHeaders[$name] = $value;
            }
        }

        return $len;
    }

    /**
     * Releases cURL callbacks after a response is read. The write and header
     * callbacks reference `$this`, creating a cycle with the handle and open
     * connection that otherwise waits for PHP's cycle collector (a long-lived
     * worker retained ~1,400 requests / ~4,200 file descriptors measured on
     * 2026-12-06). Clearing them lets the object free immediately; curl_reset()
     * alone keeps callbacks attached. Headers and body remain readable until
     * the next request.
     */
    private function release(): void
    {
        curl_setopt_array(handle: $this->curl, options: [
            CURLOPT_WRITEFUNCTION => null,
            CURLOPT_HEADERFUNCTION => null,
            CURLOPT_READFUNCTION => null,
            CURLOPT_XFERINFOFUNCTION => null,
        ]);
        $this->streamCallback = null;
    }

    /**
     * Resets handle options and clears the previous response state. Callbacks
     * repopulate these fields during the next curl_exec().
     */
    private function clearPreviousResponse(): void
    {
        curl_reset(handle: $this->curl);
        $this->reachedMaxReturnBytes = false;
        $this->returnHeaders = [];
        $this->responseBody = '';
        $this->returnBytes = 0;
    }

    /**
     * Write callback for CURLOPT_WRITEFUNCTION: buffers the response body up
     * to maxReturnBytes, or forwards each chunk to the stream callback.
     */
    private function customWriteFunction(CurlHandle $curl, string $data): int
    {
        if ($this->streamCallback !== null) {
            return ($this->streamCallback)($data);
        }

        $len = strlen(string: $data);
        $this->returnBytes += $len;

        if ($this->returnBytes > $this->maxReturnBytes) {
            $this->reachedMaxReturnBytes = true;
            // Returning 0 signals an error to cURL, aborting the transfer
            return 0;
        }

        $this->responseBody .= $data;

        return $len;
    }
}
