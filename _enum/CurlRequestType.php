<?php

declare(strict_types=1);

namespace ZanHosting\ZanCurl\_enum;

enum CurlRequestType
{
    case GET;
    case POST_MULTIPART;
    case POST_URLENCODED;
    case POST_JSON;
    /** Sends a JSON body with PATCH to partially update the resource. */
    case PATCH_JSON;
    /** Sends a JSON body with PUT to replace the resource. */
    case PUT_JSON;
    case POST_BINARY;
    /** Sends raw bytes with PUT to replace the resource. */
    case PUT_BINARY;
    case DELETE;
}
