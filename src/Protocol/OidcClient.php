<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace LibreCode\SuiteCrmOidc\Protocol;

use Facile\JoseVerifier\JWK\JwksProviderBuilder;
use Facile\OpenIDClient\Client\ClientBuilder;
use Facile\OpenIDClient\Client\ClientInterface;
use Facile\OpenIDClient\Client\Metadata\ClientMetadata;
use Facile\OpenIDClient\Issuer\Issuer;
use Facile\OpenIDClient\Issuer\Metadata\IssuerMetadata;
use Facile\OpenIDClient\Service\Builder\AuthorizationServiceBuilder;
use Facile\OpenIDClient\Service\Builder\RevocationServiceBuilder;
use Facile\OpenIDClient\Service\Builder\UserInfoServiceBuilder;
use Facile\OpenIDClient\Session\AuthSession;
use Facile\OpenIDClient\Token\IdTokenVerifierBuilder;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\Psr7\HttpFactory;
use LibreCode\SuiteCrmOidc\Config\Provider;
use Psr\Http\Client\ClientInterface as HttpClient;

final class OidcClient
{
    public const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384'];
    public const AUTH_METHODS = ['client_secret_basic', 'client_secret_post'];
    public const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    // The optional transport exists for hermetic tests; origin policy still applies.
    public function __construct(private readonly ?HttpClient $transport = null)
    {
    }

    private function context(Provider $provider): array
    {
        $origins = $provider->origins;
        $http = new TrustedHttpClient($origins, $this->transport);
        $factory = new HttpFactory();
        OriginPolicy::requireAllowed($provider->discovery_url, $origins);
        $response = $http->sendRequest($factory->createRequest('GET', $provider->discovery_url)->withHeader('Accept', 'application/json'));
        if ($response->getStatusCode() !== 200) {
            throw new Denied('discovery_failed');
        }
        $metadata = json_decode((string) $response->getBody(), true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($metadata) || ($metadata['issuer'] ?? null) !== $provider->issuer
            || !in_array($provider->signing_alg, self::ALGORITHMS, true)
            || !in_array($provider->auth_method, self::AUTH_METHODS, true)) {
            throw new Denied('issuer_mismatch');
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
            if (!is_string($metadata[$key] ?? null)) {
                throw new Denied('missing_endpoint');
            }
            OriginPolicy::requireAllowed($metadata[$key], $origins);
        }
        foreach (['userinfo_endpoint', 'end_session_endpoint', 'revocation_endpoint'] as $key) {
            if (isset($metadata[$key])) {
                if (!is_string($metadata[$key])) {
                    throw new Denied('invalid_endpoint');
                }
                OriginPolicy::requireAllowed($metadata[$key], $origins);
            }
        }
        if (!in_array('code', (array) ($metadata['response_types_supported'] ?? []), true)
            || !in_array($provider->signing_alg, (array) ($metadata['id_token_signing_alg_values_supported'] ?? []), true)
            || !in_array($provider->auth_method, (array) ($metadata['token_endpoint_auth_methods_supported'] ?? ['client_secret_basic']), true)
            || (isset($metadata['code_challenge_methods_supported']) && !in_array('S256', (array) $metadata['code_challenge_methods_supported'], true))) {
            throw new Denied('unsupported_provider');
        }
        $keys = (new JwksProviderBuilder())->withJwksUri($metadata['jwks_uri'])
            ->withHttpClient($http)->withRequestFactory($factory)->build();
        $issuer = new Issuer(IssuerMetadata::fromArray($metadata), $keys);
        $client = (new ClientBuilder())->setIssuer($issuer)->setHttpClient($http)
            ->setClientMetadata(ClientMetadata::fromArray([
                'client_id' => $provider->client_id,
                'client_secret' => $provider->client_secret,
                'token_endpoint_auth_method' => $provider->auth_method,
                'revocation_endpoint_auth_method' => $provider->auth_method,
                'id_token_signed_response_alg' => $provider->signing_alg,
                'redirect_uris' => [$provider->callback()],
                'response_types' => ['code'],
                'grant_types' => ['authorization_code'],
            ]))->build();
        return [$client, $metadata, $http, $factory];
    }

    public function authorizationUrl(Provider $provider, array $attempt): string
    {
        [$client, , $http, $factory] = $this->context($provider);
        $params = [
            'scope' => $provider->scopes, 'response_type' => 'code', 'response_mode' => 'query',
            'state' => $attempt['state'], 'nonce' => $attempt['nonce'],
            'code_challenge_method' => 'S256',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $attempt['code_verifier'], true)), '+/', '-_'), '='),
        ];
        if ($provider->max_age !== null) {
            $params['max_age'] = (string) $provider->max_age;
        }
        if ($provider->required_acr !== null) {
            $params['acr_values'] = $provider->required_acr;
        }
        return (new AuthorizationServiceBuilder())->setHttpClient($http)->setRequestFactory($factory)
            ->build()->getAuthorizationUri($client, $params);
    }

    public function exchange(Provider $provider, array $attempt, string $code, ?string $responseIssuer): array
    {
        [$client, $metadata, $http, $factory] = $this->context($provider);
        if (($responseIssuer !== null && $responseIssuer !== $provider->issuer)
            || (($metadata['authorization_response_iss_parameter_supported'] ?? false) === true && $responseIssuer === null)) {
            throw new Denied('issuer_mismatch');
        }
        $authSession = AuthSession::fromArray($attempt);
        $builder = (new IdTokenVerifierBuilder())->setClockTolerance(30);
        $tokens = (new AuthorizationServiceBuilder())->setHttpClient($http)->setRequestFactory($factory)
            ->setIdTokenVerifierBuilder($builder)->build()
            ->callback($client, ['code' => $code, 'state' => $attempt['state']], $provider->callback(), $authSession, $provider->max_age);
        $idToken = $tokens->getIdToken();
        $accessToken = $tokens->getAccessToken();
        if (!is_string($idToken) || $idToken === '' || strlen($idToken) > 32768
            || !is_string($accessToken) || $accessToken === '' || strlen($accessToken) > 32768
            || strcasecmp((string) ($tokens->getTokenType() ?? 'Bearer'), 'Bearer') !== 0) {
            throw new Denied('missing_token');
        }

        // The library verifies the ID token during exchange. Explicitly validate
        // the access-token hash as well, when the ID token contains at_hash.
        $claims = $builder->build($client)->withNonce($attempt['nonce'])
            ->withMaxAge($provider->max_age)->withAccessToken($accessToken)->verify($idToken);
        $subject = self::subject($claims['sub'] ?? null);
        if (($claims['iss'] ?? null) !== $provider->issuer
            || !is_string($claims['nonce'] ?? null) || !hash_equals($attempt['nonce'], $claims['nonce'])) {
            throw new Denied('invalid_identity');
        }
        self::assertAudience($claims, $provider->client_id, true);
        if (!is_int($claims['iat'] ?? null) || !is_int($claims['exp'] ?? null)
            || $claims['iat'] > time() + 30 || $claims['iat'] < time() - 300 || $claims['exp'] <= time() - 30
            || $claims['exp'] <= $claims['iat']) {
            throw new Denied('invalid_token_time');
        }
        if ($provider->max_age !== null && (!is_int($claims['auth_time'] ?? null)
            || $claims['auth_time'] > time() + 30 || $claims['auth_time'] < time() - $provider->max_age - 30)) {
            throw new Denied('auth_time_required');
        }
        if ($provider->required_acr !== null && ($claims['acr'] ?? null) !== $provider->required_acr) {
            throw new Denied('acr_required');
        }
        $profile = [];
        if (isset($metadata['userinfo_endpoint'])) {
            $profile = (new UserInfoServiceBuilder())->setHttpClient($http)->setRequestFactory($factory)->build()
                ->getUserInfo($client, $tokens);
            if (($profile['sub'] ?? null) !== $subject) {
                throw new Denied('userinfo_subject_mismatch');
            }
        }
        // Never merge untrusted UserInfo into security claims. An e-mail and its
        // verification flag must come from the same signed/subject-bound source.
        $emailSource = array_key_exists('email', $profile) ? $profile : $claims;
        $groupSource = array_key_exists($provider->group_claim, $profile) ? $profile : $claims;
        $groups = self::groups($groupSource[$provider->group_claim] ?? []);
        if (($provider->required_groups ?? []) !== [] && !array_intersect($provider->required_groups, $groups)) {
            throw new Denied('group_required');
        }
        $sid = array_key_exists('sid', $claims) ? self::subject($claims['sid']) : null;
        return [
            'subject' => $subject, 'sid' => $sid, 'groups' => $groups, 'issued_at' => $claims['iat'],
            'email' => is_string($emailSource['email'] ?? null) ? $emailSource['email'] : null,
            'email_verified' => ($emailSource['email_verified'] ?? false) === true,
            'name' => is_string($profile['name'] ?? null) ? $profile['name'] : (is_string($claims['name'] ?? null) ? $claims['name'] : null),
            'id_token' => $provider->rp_logout && isset($metadata['end_session_endpoint']) ? $idToken : null,
            'access_token' => $provider->revoke_tokens && isset($metadata['revocation_endpoint']) ? $accessToken : null,
        ];
    }

    public static function subject(mixed $subject): string
    {
        if (!is_string($subject) || $subject === '' || strlen($subject) > 255 || preg_match('/[^\x21-\x7e]/', $subject)) {
            throw new Denied('invalid_subject');
        }
        return $subject;
    }

    public static function groups(mixed $groups): array
    {
        if (!is_array($groups) || !array_is_list($groups) || count($groups) > 1000) {
            throw new Denied('invalid_groups');
        }
        foreach ($groups as $group) {
            if (!is_string($group) || $group === '' || strlen($group) > 255 || preg_match('/[\x00-\x1f\x7f]/', $group)) {
                throw new Denied('invalid_groups');
            }
        }
        return array_values(array_unique($groups));
    }

    public static function assertAudience(array $claims, string $clientId, bool $requireAzp): void
    {
        $aud = $claims['aud'] ?? null;
        $aud = is_string($aud) ? [$aud] : $aud;
        if (!is_array($aud) || !array_is_list($aud) || !$aud || !in_array($clientId, $aud, true)) {
            throw new Denied('invalid_audience');
        }
        foreach ($aud as $value) {
            if (!is_string($value) || $value === '') {
                throw new Denied('invalid_audience');
            }
        }
        if (($requireAzp && count($aud) > 1 && ($claims['azp'] ?? null) !== $clientId)
            || (isset($claims['azp']) && $claims['azp'] !== $clientId)) {
            throw new Denied('invalid_audience');
        }
    }

    private function signingKeys(ClientInterface $client, string $algorithm): array
    {
        $set = $client->getIssuer()->getJwksProvider()->getJwks();
        $selected = [];
        $seen = [];
        foreach ($set['keys'] ?? [] as $key) {
            if (!is_array($key) || ($key['alg'] ?? $algorithm) !== $algorithm
                || ($key['use'] ?? 'sig') !== 'sig'
                || (isset($key['key_ops']) && (!is_array($key['key_ops']) || !in_array('verify', $key['key_ops'], true)))
                || ($key['kty'] ?? '') !== (str_starts_with($algorithm, 'RS') ? 'RSA' : 'EC')) {
                continue;
            }
            if (isset($key['kid'])) {
                if (!is_string($key['kid']) || isset($seen[$key['kid']])) {
                    throw new Denied('invalid_jwks');
                }
                $seen[$key['kid']] = true;
            }
            $selected[] = $key;
        }
        return JWK::parseKeySet(['keys' => $selected], $algorithm);
    }

    public function logoutClaims(Provider $provider, string $token): array
    {
        if (!$provider->backchannel_logout || strlen($token) > 32768) {
            throw new Denied('logout_disabled');
        }
        [$client] = $this->context($provider);
        $keys = $this->signingKeys($client, $provider->signing_alg);
        $headers = new \stdClass();
        // Decode with the selected trusted keys only. No jku/x5u resolution.
        $decoded = JWT::decode($token, count($keys) === 1 ? reset($keys) : $keys, $headers);
        $claims = (array) $decoded;
        $events = $claims['events'] ?? null;
        if ((isset($headers->kid) && (!is_string($headers->kid) || !array_key_exists($headers->kid, $keys)))
            || ($headers->alg ?? null) !== $provider->signing_alg
            || (isset($headers->typ) && !in_array(strtolower((string) $headers->typ), ['logout+jwt', 'jwt'], true))
            || isset($headers->crit)
            || ($claims['iss'] ?? null) !== $provider->issuer
            || array_key_exists('nonce', $claims)
            || !is_int($claims['iat'] ?? null) || $claims['iat'] > time() + 30 || $claims['iat'] < time() - 300 || $claims['iat'] < time() - 300
            || !is_object($events) || !isset($events->{self::LOGOUT_EVENT})
            || !is_object($events->{self::LOGOUT_EVENT})
            || (array) $events->{self::LOGOUT_EVENT} !== []) {
            throw new Denied('invalid_logout_token');
        }
        self::assertAudience($claims, $provider->client_id, false);
        $sub = array_key_exists('sub', $claims) ? self::subject($claims['sub']) : null;
        $sid = array_key_exists('sid', $claims) ? self::subject($claims['sid']) : null;
        if ($sub === null && $sid === null) {
            throw new Denied('invalid_logout_token');
        }
        return ['jti' => self::subject($claims['jti'] ?? null), 'subject' => $sub, 'sid' => $sid, 'issued_at' => $claims['iat']];
    }

    public function inspect(Provider $provider): array
    {
        [$client, $metadata] = $this->context($provider);
        $keys = $this->signingKeys($client, $provider->signing_alg);
        return [
            'signing_keys' => count($keys),
            'userinfo' => isset($metadata['userinfo_endpoint']),
            'rp_logout' => isset($metadata['end_session_endpoint']),
            'backchannel_logout' => ($metadata['backchannel_logout_supported'] ?? false) === true,
            'revocation' => isset($metadata['revocation_endpoint']),
            's256_advertised' => in_array('S256', (array) ($metadata['code_challenge_methods_supported'] ?? []), true),
        ];
    }

    public function remoteLogout(Provider $provider, ?string $idToken, ?string $accessToken): ?string
    {
        if ($idToken === null && $accessToken === null) {
            return null;
        }
        [$client, $metadata, $http, $factory] = $this->context($provider);
        if ($provider->revoke_tokens && $accessToken !== null && isset($metadata['revocation_endpoint'])) {
            (new RevocationServiceBuilder())->setHttpClient($http)->setRequestFactory($factory)->build()
                ->revoke($client, $accessToken, ['token_type_hint' => 'access_token']);
        }
        if (!$provider->rp_logout || $idToken === null || !isset($metadata['end_session_endpoint'])) {
            return null;
        }
        $endpoint = $metadata['end_session_endpoint'];
        return $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . http_build_query([
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => $provider->base_url . '/oidc/logged-out',
        ], '', '&', PHP_QUERY_RFC3986);
    }
}
