<?php

declare(strict_types=1);

namespace App\Middleware;

use App\Token\JwtSigner;
use App\Token\TokenException;

final class JwtAuthMiddleware implements MiddlewareInterface
{
    public const ATTR_AUTH_PAYLOAD = 'auth.payload';

    public function __construct(
        private JwtSigner $signer,
    ) {
    }

    public function process(Request $request, callable $next): Response
    {
        $header = $request->getHeader('Authorization');
        if ($header === null || !preg_match('/^Bearer\s+(\S+)$/i', trim($header), $matches)) {
            return Response::json(401, ['error' => 'missing_bearer_token']);
        }

        $token = $matches[1];

        try {
            $payload = $this->signer->verify($token);
        } catch (TokenException $e) {
            $reason = match ($e->getCode()) {
                TokenException::CODE_EXPIRED => 'token_expired',
                TokenException::CODE_NOT_BEFORE => 'token_not_yet_valid',
                TokenException::CODE_INVALID_SIGNATURE => 'invalid_signature',
                TokenException::CODE_UNSUPPORTED_ALG => 'unsupported_algorithm',
                default => 'invalid_token',
            };

            return Response::json(401, ['error' => $reason]);
        }

        return $next($request->withAttribute(self::ATTR_AUTH_PAYLOAD, $payload));
    }
}
