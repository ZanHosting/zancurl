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
use function array_map;
use function array_replace;
use function array_shift;
use function count;
use function ctype_digit;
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
use function inet_pton;
use function is_array;
use function is_int;
use function is_string;
use function json_encode;
use function max;
use function min;
use function ord;
use function rtrim;
use function spl_object_id;
use function str_contains;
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
 * HTTP requests through the cURL extension: GET, DELETE, the POST
 * kinds (multipart, urlencoded, JSON, binary), and JSON or binary PATCH
 * and PUT, with custom headers and cURL
 * options. Defaults to verified HTTPS with redirects disabled; a caller
 * allows HTTP, redirects or unverified TLS through customOptions.
 * A request limited to public destinations resolves the host itself,
 * keeping the checked addresses in the cache it was given, or the one
 * ZanCacheDetector finds.
 * Usage:
 *  - $curl = new ZanCurl();
 *  - $response = $curl->sendRequest($url, $requestType, $postFields);
 */
class ZanCurl
{
    private const int PUBLIC_DNS_CACHE_MIN_SEC = 30;
    private const int PUBLIC_DNS_CACHE_MAX_SEC = 600;
    /** Followed by the hostname alone, so nothing else of a URL, which may be a signed address, is kept. */
    private const string PUBLIC_DESTINATION_CACHE_PREFIX = 'ZanCURL:public-destination:v2:';

    private array $returnHeaders = [];
    private int $maxReturnBytes;
    private int $returnBytes = 0;
    private bool $reachedMaxReturnBytes = false;
    private string $responseBody = '';
    private ?Closure $streamCallback = null;

    private CurlHandle $curl;

    /** Where this process reaches the hostnames it serves itself; none until connectHostsThrough(). */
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
     * Send this process's HTTPS requests to the hostnames `$connector`
     * names to the address it gives instead, keeping each hostname in the
     * Host header: a server's calls to sites it serves itself then reach
     * it directly, through the connector's own certificates. Set once, at
     * start. A request limited to public destinations is never connected.
     */
    public static function connectHostsThrough(HostConnector $connector): void
    {
        self::$hostConnector = $connector;
    }

    /**
     * Whether this process sends an HTTPS request to `$host` through its
     * connector (connectHostsThrough()) rather than to the host's own
     * address: true for a hostname it serves itself.
     */
    public static function connects(string $host): bool
    {
        return self::$hostConnector?->baseUrlFor(host: $host) !== null;
    }

    /**
     * @param string $url
     * @param CurlRequestType $requestType
     * @param array|null $postFields
     * @param string|null $binaryPayload
     * @param array $customOptions
     * @param array $customHeaders
     * @param callable|null $streamCallback Must return received bytes or zero
     *     to stop streaming.
     * @param int $maxReturnBytes Ignored if $streamCallback is set.
     * @param bool $publicDestinationOnly True unless you pass false. Resolve,
     *     validate, and pin the destination to public IP addresses only (HTTPS
     *     on port 443, a DNS name, no proxy, no HostConnector). Redirects are
     *     never followed, in either setting. Pass false by name for a service of your own at an
     *     internal address.
     *     A destination refused for what it is says so in the response
     *     (CurlResponse::$destinationRefused).
     *
     * @return CurlResponse
     */
    public function sendRequest(
        #[SensitiveParameter] string $url,
        CurlRequestType $requestType = CurlRequestType::GET,
        ?array $postFields = null,
        ?string $binaryPayload = null,
        array $customOptions = [],
        array $customHeaders = [],
        int $maxReturnBytes = 10_000_000,
        ?callable $streamCallback = null,
        bool $publicDestinationOnly = true,
    ): CurlResponse {
        return $this->send(
            request: new CurlRequest(
                url: $url,
                requestType: $requestType,
                postFields: $postFields,
                binaryPayload: $binaryPayload,
                customOptions: $customOptions,
                customHeaders: $customHeaders,
                maxReturnBytes: $maxReturnBytes,
                streamCallback: $streamCallback === null
                    ? null
                    : $streamCallback(...),
                publicDestinationOnly: $publicDestinationOnly,
            ),
        );
    }

    /** `$request`, sent and waited for. */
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
            // A callback that throws ends curl_exec() early; its exception goes on, and the callbacks still go.
            $this->release();
        }
        return $response;
    }

    /**
     * Send the requests `$next` gives, at most `$atOnce` at the same time:
     * as each one ends, `$onResponse` is handed it with its response, and
     * the next one is sent in its place, until `$next` gives null and the
     * last has ended. `$onResponse` may give a request of its own to send
     * before the next one `$next` gives, even once `$next` has given null,
     * such as the same request sent again without what the server could
     * not take. Each request has a handle of its own; the cache is the one
     * public destinations are checked with.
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
        /** @var array<int, self> $sending By their handle's object id. */
        $sending = [];
        /** @var array<int, CurlRequest> $requests By their handle's object id. */
        $requests = [];
        $exhausted = false;
        /** @var list<CurlRequest> $followUps What `$onResponse` gave, sent first. */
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
     * Set this handle's options for `$request`, forgetting the previous
     * one's; a response saying why when it can't be sent.
     */
    private function prepare(
        #[SensitiveParameter] CurlRequest $request,
    ): ?CurlResponse {
        $url = $request->url;
        $requestType = $request->requestType;
        $postFields = $request->postFields;
        $binaryPayload = $request->binaryPayload;
        $publicDestinationOnly = $request->publicDestinationOnly;
        // Answered only when the request is refused here, before anything is sent.
        $curlResponse = new CurlResponse(requestNeverSent: true);
        $this->streamCallback = $request->streamCallback;
        $this->maxReturnBytes = $request->maxReturnBytes;
        $this->clearPreviousResponse();
        $headers = [];

        if (
            !$publicDestinationOnly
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
        if ($postFields === null && $sendsFields) {
            $curlResponse->errorMessage = 'Post fields are required for this request type.';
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
                $options[CURLOPT_POSTFIELDS] = $postFields;
                break;
            case CurlRequestType::POST_URLENCODED:
                $headers[] = 'Content-Type: application/x-www-form-urlencoded';
                $options[CURLOPT_POSTFIELDS] =
                    http_build_query(
                        data: $postFields,
                    );
                break;
            case CurlRequestType::PATCH_JSON:
            case CurlRequestType::PUT_JSON:
            case CurlRequestType::POST_JSON:
                $headers[] = 'Content-Type: application/json';
                $options[CURLOPT_POSTFIELDS] = json_encode(
                    value: $postFields,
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
                // Curl reads the body from the file as it sends it, a buffer at a time, and is told its length so it is not sent in chunks. PHP's curl has no option for a POST body's length, so it is sent as an upload, whose method is named below (PUT's is set further down).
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
                    // An empty string tells curl the body has ended.
                    $read = $binaryFile->eof()
                        ? false
                        : $binaryFile->fread(
                            length: $length,
                        );
                    return $read === false ? '' : $read;
                };
                break;
            case CurlRequestType::DELETE:
                // No body: its method is set below.
                break;
        }
        // A method curl has no option of its own for: its body, if any, is sent as a POST's is.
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
        $connected = $connector === null || $publicDestinationOnly
            ? null
            : $this->connectedUrl(
                url: $url,
                connector: $connector,
            );
        if ($connected !== null) {
            $headers[] = 'Host: ' . $connected->host;
        }
        $options[CURLOPT_URL] = $connected->url ?? $url;
        $connectorHeaders = $connector === null ? [] : $connector->headers();
        // A request to a hostname the connector serves carries its headers, which win over the request's own of the same name: also one limited to public destinations, which is not connected but goes out to the hostname's own address and comes back in.
        $carriesConnectorHeaders =
            $connectorHeaders !== []
            && (
                $connected !== null
                || (
                    $publicDestinationOnly
                    && self::connectorServes(url: $url, connector: $connector)
                )
            );
        $options[CURLOPT_HTTPHEADER] = $this->buildCurlHeaders(
            defaultHeaders: $headers,
            customHeaders: $carriesConnectorHeaders
                ? array_replace(
                    $request->customHeaders,
                    $connectorHeaders,
                ) : $request->customHeaders,
        );
        $options = array_replace($options, $request->customOptions);
        if ($connected !== null) {
            $options = array_replace($options, $connector->curlOptions());
        }

        if ($publicDestinationOnly) {
            $publicOptions = $this->publicDestinationOptions($url);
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
     * The response to the request this handle just ran: `$curlError` and
     * its code `$curlErrorCode` when curl failed, `$returned` when it handed the body back instead of
     * to the write function.
     */
    private function responseOf(
        ?string $curlError,
        int $curlErrorCode,
        ?string $returned,
    ): CurlResponse {
        $curlResponse = new CurlResponse();
        // A transfer that broke off after its headers still came with them.
        $curlResponse->headers = $this->returnHeaders;
        if ($curlError !== null) {
            $curlResponse->timedOut =
                $curlErrorCode
                === CURLE_OPERATION_TIMEDOUT;
            // Failures before a connection could carry the request; a timeout may come after it was sent.
            $curlResponse->requestNeverSent = match ($curlErrorCode) {
                CURLE_COULDNT_RESOLVE_PROXY,
                CURLE_COULDNT_RESOLVE_HOST,
                CURLE_COULDNT_CONNECT,
                CURLE_SSL_CONNECT_ERROR,
                // 60, libcurl's CURLE_PEER_FAILED_VERIFICATION, under the only name PHP gives it.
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

    /** Whether `$url` names a hostname the connector serves, whatever its scheme and port. */
    private static function connectorServes(
        #[SensitiveParameter] string $url,
        HostConnector $connector,
    ): bool {
        try {
            $host = new Uri($url)->getHost();
        } catch (InvalidUriException) {
            return false;
        }
        return $host !== null && $connector->baseUrlFor(host: $host) !== null;
    }

    /**
     * Where an HTTPS request on the default port goes through the
     * connector, path and query kept; null when the connector leaves its
     * hostname alone or the URL is not one it connects.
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
     * Where a request limited to public destinations goes: its URL, once
     * its form is checked (https on port 443, a hostname rather than an
     * address), with the public addresses its hostname resolves to,
     * pinned for curl. The addresses are cached by the hostname alone, so
     * nothing else of the URL, which may be a signed address, is kept,
     * and every URL is checked and sent in the same normalized form,
     * whose hostname is the one pinned.
     */
    private function publicDestinationOptions(
        #[SensitiveParameter] string $url,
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
        // An IPv6 address comes in brackets.
        $address = trim(string: $host, characters: '[]');
        if (filter_var(value: $address, filter: FILTER_VALIDATE_IP) !== false) {
            return PublicDestinationOptions::refused(
                errorMessage: 'requires a valid DNS hostname.',
            );
        }

        $cacheKey = self::PUBLIC_DESTINATION_CACHE_PREFIX . $host;
        // The cache is found only for the first public request, when none was given.
        $this->cache ??= ZanCacheDetector::detect();
        /** @var string|null $cachedResolveEntry */
        $cachedResolveEntry = $this->cache->get(key: $cacheKey);
        if ($cachedResolveEntry !== null) {
            return PublicDestinationOptions::success(
                url: $uri->toString(),
                curlResolveEntry: $cachedResolveEntry,
            );
        }

        $resolved = new ZanDns(cache: $this->cache)->addresses(hostname: $host);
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
            $invalidIp =
                $binary === false
                || filter_var(
                    value: $address,
                    filter: FILTER_VALIDATE_IP,
                    options: FILTER_FLAG_GLOBAL_RANGE,
                ) === false;
            if ($invalidIp) {
                return PublicDestinationOptions::refused(
                    errorMessage: 'DNS answer is an invalid IP.',
                );
            }

            $isMulticast = match (strlen($binary)) {
                4 => ord($binary[0]) >= 224 && ord($binary[0]) <= 239,
                16 => ord($binary[0]) === 255,
                default => false,
            };
            if ($isMulticast) {
                return PublicDestinationOptions::refused(
                    errorMessage: 'DNS answer is a multicast address.',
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
        array $customHeaders,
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
    private function mergeHeaders(array $defaults, array $custom): array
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

    public function getAllReturnHeaders(): array
    {
        return $this->returnHeaders;
    }

    public function getReturnHeader(string $name): string|array|null
    {
        $name = strtolower(string: trim(string: $name));
        return $this->returnHeaders[$name] ?? null;
    }

    public function getCacheExpirationSec(): int
    {
        $value = $this->getReturnHeader(name: 'Cache-Control');
        if (empty($value) || is_array(value: $value)) {
            return 0;
        }

        // Split by comma, normalize whitespace
        $parts = array_map(
            callback: 'trim',
            array: explode(
                separator: ',',
                string: $value,
            ),
        );

        foreach ($parts as $part) {
            // Look for max-age=NNN
            if (stripos(haystack: $part, needle: 'max-age=') === 0) {
                $seconds = substr(string: $part, offset: 8); // after "max-age="
                $seconds = trim(string: $seconds);

                // Ensure it's a valid integer
                if (ctype_digit(text: $seconds)) {
                    return (int)$seconds;
                }
            }
        }

        return 0;
    }

    /**
     * Drop the handle's callbacks once its answer is read. The write and
     * header callbacks refer back to this object, so while they are set,
     * the object, its handle and the connection the handle keeps open
     * form a cycle that only PHP's cycle collector frees: a long-lived
     * worker kept the handles and open connections of about 1,400 HTTP
     * requests (some 4,200 file descriptors, measured 2026-12-06) until a
     * collection ran. Dropped, the object goes as soon as nothing names
     * it. A progress function a caller set goes too, as it may hold what
     * refers back. curl_reset() would not do, as it keeps
     * the callbacks. The answer's headers and body stay readable, and the
     * next request sets the callbacks again.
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
     * Forget the previous request's handle options and answer. The write
     * and header callbacks fill these again while curl_exec() runs.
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
     * Write callback for CURLOPT_WRITEFUNCTION: keeps the body, up to
     * maxReturnBytes, or hands each chunk to the stream callback.
     *
     * libcurl passes the handle.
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
