<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_enum;

enum CurlRequestType
{
    case GET;
    case POST_MULTIPART;
    case POST_URLENCODED;
    case POST_JSON;
    /** A JSON body sent as PATCH: it changes only the fields it names. */
    case PATCH_JSON;
    /** A JSON body sent as PUT: it replaces what the resource holds with what it names. */
    case PUT_JSON;
    case POST_BINARY;
    /** Raw bytes sent as PUT: they replace what the resource holds. */
    case PUT_BINARY;
    case DELETE;
}
