<?php

declare(strict_types=1);

require __DIR__ . '/../src/autoload.php';

use App\Auth\AuthService;
use App\Auth\RequireRole;
use App\Middleware\JwtAuthMiddleware;
use App\Middleware\RbacMiddleware;
use App\Middleware\Request;
use App\Middleware\Response;
use App\Store\InMemoryRefreshTokenStore;
use App\Token\JwtSigner;
use App\Token\TokenException;
use App\Token\TokenPayload;

#[RequireRole('user', 'admin')]
final class ReportsController
{
    public function index(Request $request): Response
    {
        /** @var TokenPayload $payload */
        $payload = $request->getAttribute(JwtAuthMiddleware::ATTR_AUTH_PAYLOAD);
        return Response::json(200, ['subject' => $payload->getSubject(), 'action' => 'index']);
    }

    #[RequireRole('admin')]
    public function destroy(Request $request): Response
    {
        return Response::json(200, ['deleted' => true]);
    }
}
