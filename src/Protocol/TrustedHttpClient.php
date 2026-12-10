<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace LibreCode\SuiteCrmOidc\Protocol;

use GuzzleHttp\Client;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/** Every outbound discovery, token, JWKS and UserInfo request has the same
 * origin policy. Trusted origins are deployment-owned, never taken from claims.
 * Network egress/DNS trust remains an operator responsibility.
 */
final class TrustedHttpClient implements ClientInterface
{
    public function __construct(private readonly array $origins, private readonly ?ClientInterface $transport = null)
    {
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        OriginPolicy::requireAllowed((string) $request->getUri(), $this->origins);
        if (!in_array($request->getMethod(), ['GET', 'POST'], true)) {
            throw new Denied('invalid_http_method');
        }
        if ($this->transport !== null) {
            $response = $this->transport->sendRequest($request);
        } else {
            $limit = 1048576;
            $response = (new Client([
                'verify' => true,
                'allow_redirects' => false,
                'http_errors' => false,
                'proxy' => '',
                'connect_timeout' => 3,
                'timeout' => 10,
                'on_headers' => static function (ResponseInterface $response) use ($limit): void {
                    if ((int) $response->getHeaderLine('Content-Length') > $limit) {
                        throw new Denied('response_too_large');
                    }
                },
                'progress' => static function ($total, $downloaded) use ($limit): void {
                    if ($downloaded > $limit) {
                        throw new Denied('response_too_large');
                    }
                },
            ]))->send($request);
        }
        if ($response->getStatusCode() >= 300 && $response->getStatusCode() < 400) {
            throw new Denied('redirect_not_allowed');
        }
        if ($response->getBody()->getSize() !== null && $response->getBody()->getSize() > 1048576) {
            throw new Denied('response_too_large');
        }
        return $response;
    }
}
