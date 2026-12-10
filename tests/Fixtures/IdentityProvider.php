<?php
declare(strict_types=1);

namespace LibreCode\SuiteCrmOidc\Tests\Fixtures;

use Firebase\JWT\JWT;
use GuzzleHttp\Psr7\Response;
use OpenSSLAsymmetricKey;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

final class IdentityProvider implements ClientInterface
{
    public const ISSUER = 'https://idp.example.test';
    public const ACCESS = 'synthetic-access-token';
    public const SUBJECT = 'test-subject';
    public const CLIENT = 'test-client';
    public const SECRET = 'test-secret-only';
    public array $metadata;
    public array $requests = [];
    public array $claimOverrides = [];
    public array $profileOverrides = [];
    public ?array $authorization = null;
    public bool $badSignature = false;
    public bool $revoked = false;
    private OpenSSLAsymmetricKey $key;
    private array $jwks;

    public function __construct()
    {
        $this->key = openssl_pkey_new(['private_key_bits'=>2048, 'private_key_type'=>OPENSSL_KEYTYPE_RSA]);
        $details = openssl_pkey_get_details($this->key);
        $this->jwks = ['keys' => [[
            'kty'=>'RSA','kid'=>'fixture-key','use'=>'sig','alg'=>'RS256',
            'n'=>self::b64($details['rsa']['n']), 'e'=>self::b64($details['rsa']['e']),
        ]]];
        $this->metadata = [
            'issuer'=>self::ISSUER,
            'authorization_endpoint'=>self::ISSUER.'/authorize',
            'token_endpoint'=>self::ISSUER.'/token',
            'jwks_uri'=>self::ISSUER.'/jwks',
            'userinfo_endpoint'=>self::ISSUER.'/userinfo',
            'end_session_endpoint'=>self::ISSUER.'/logout',
            'revocation_endpoint'=>self::ISSUER.'/revoke',
            'response_types_supported'=>['code'],
            'response_modes_supported'=>['query'],
            'grant_types_supported'=>['authorization_code'],
            'subject_types_supported'=>['public'],
            'id_token_signing_alg_values_supported'=>['RS256'],
            'token_endpoint_auth_methods_supported'=>['client_secret_basic','client_secret_post'],
            'revocation_endpoint_auth_methods_supported'=>['client_secret_basic','client_secret_post'],
            'code_challenge_methods_supported'=>['S256'],
            'backchannel_logout_supported'=>true,
            'authorization_response_iss_parameter_supported'=>true,
        ];
    }

    public static function b64(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    public function acceptAuthorization(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $params);
        $this->authorization = $params;
        return $params;
    }

    public function jwt(array $claims, ?array $headers = null): string
    {
        $key = $this->badSignature
            ? openssl_pkey_new(['private_key_bits'=>2048, 'private_key_type'=>OPENSSL_KEYTYPE_RSA])
            : $this->key;
        return JWT::encode($claims, $key, 'RS256', 'fixture-key', $headers);
    }

    public function logoutJwt(array $overrides = []): string
    {
        return $this->jwt(array_replace([
            'iss'=>self::ISSUER, 'aud'=>self::CLIENT, 'iat'=>time(),
            'jti'=>'logout-event-1', 'sid'=>'test-sid', 'sub'=>self::SUBJECT,
            'events'=>['http://schemas.openid.net/event/backchannel-logout'=>(object) []],
        ], $overrides), ['typ'=>'logout+jwt']);
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $path = $request->getUri()->getPath();
        $this->requests[] = [$request->getMethod(), $path];
        if ((string) $request->getUri()->getHost() !== 'idp.example.test') {
            throw new RuntimeException('Unexpected host in mock');
        }
        return match ($path) {
            '/.well-known/openid-configuration' => $this->json($this->metadata),
            '/jwks' => $this->json($this->jwks),
            '/token' => $this->exchange($request),
            '/userinfo' => $this->userinfo($request),
            '/revoke' => $this->revoke($request),
            default => new Response(404),
        };
    }

    private function json(array $data): ResponseInterface
    {
        return new Response(200, ['Content-Type'=>'application/json'], json_encode($data, JSON_THROW_ON_ERROR));
    }

    private function exchange(RequestInterface $request): ResponseInterface
    {
        parse_str((string) $request->getBody(), $body);
        $params = $this->authorization;
        $basic = 'Basic '.base64_encode(self::CLIENT.':'.self::SECRET);
        $credentials = $request->getHeaderLine('Authorization') === $basic
            || (($body['client_id'] ?? null) === self::CLIENT && ($body['client_secret'] ?? null) === self::SECRET);
        if (!$params || !$credentials || $request->getMethod() !== 'POST'
            || ($body['code'] ?? null) !== 'authorization-code'
            || ($body['grant_type'] ?? null) !== 'authorization_code'
            || ($body['redirect_uri'] ?? null) !== $params['redirect_uri']
            || self::b64(hash('sha256', $body['code_verifier'] ?? '', true)) !== $params['code_challenge']) {
            return new Response(400, ['Content-Type'=>'application/json'], '{"error":"invalid_grant"}');
        }
        $claims = array_replace([
            'iss'=>self::ISSUER, 'aud'=>self::CLIENT, 'sub'=>self::SUBJECT, 'sid'=>'test-sid',
            'nonce'=>$params['nonce'], 'iat'=>time(), 'exp'=>time()+600, 'auth_time'=>time(),
            'at_hash'=>self::b64(substr(hash('sha256', self::ACCESS, true), 0, 16)),
            'acr'=>'urn:example:mfa',
        ], $this->claimOverrides);
        return $this->json([
            'access_token'=>self::ACCESS, 'token_type'=>'Bearer', 'expires_in'=>300,
            'id_token'=>$this->jwt($claims),
        ]);
    }

    private function userinfo(RequestInterface $request): ResponseInterface
    {
        if ($request->getHeaderLine('Authorization') !== 'Bearer '.self::ACCESS) {
            return new Response(401);
        }
        return $this->json(array_replace([
            'sub'=>self::SUBJECT,'email'=>'test-user@example.test','email_verified'=>true,
            'name'=>'Test User','groups'=>['Accounting'],
        ], $this->profileOverrides));
    }

    private function revoke(RequestInterface $request): ResponseInterface
    {
        parse_str((string) $request->getBody(), $body);
        $this->revoked = ($body['token'] ?? null) === self::ACCESS;
        return new Response($this->revoked ? 200 : 400);
    }
}
