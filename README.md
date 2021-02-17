# php-jwt-auth-middleware

Lightweight PHP 8.0 JWT (HS256) authentication, refresh token rotation with reuse detection, and PHP 8 attribute-based RBAC middleware.

## Features

- **HS256 JWT Signer** (`App\Token\JwtSigner`): constant-time signature verification, strict `alg` enforcement (rejects `alg: none`), `iat` / `exp` / `nbf` validation, injectable clock, and configurable clock-skew leeway.
- **Refresh Token Rotation** (`App\Auth\AuthService`): opaque SHA-256 hashed refresh tokens behind `RefreshTokenStoreInterface`, with token-family tracking that revokes the entire session family if a rotated token is replayed.
- **Attribute-Based RBAC** (`App\Auth\RequireRole`, `App\Middleware\RbacMiddleware`): declarative PHP 8.0 `#[RequireRole(...)]` attributes on controller classes and methods (OR within one attribute, AND across stacked attributes).
- **Bearer Auth Middleware** (`App\Middleware\JwtAuthMiddleware`): case-insensitive `Authorization: Bearer <token>` parsing and structured JSON error responses.

## Architecture

```text
src/
├── Auth/        # AuthService, TokenPair, #[RequireRole] attribute
├── Middleware/  # Request, Response, MiddlewareInterface, JwtAuthMiddleware, RbacMiddleware
├── Store/       # RefreshTokenStoreInterface, RefreshTokenRecord, InMemoryRefreshTokenStore
└── Token/       # JwtSigner, TokenPayload, TokenException
```

## Usage

```php
use App\Auth\AuthService;
use App\Auth\RequireRole;
use App\Middleware\JwtAuthMiddleware;
use App\Middleware\RbacMiddleware;
use App\Store\InMemoryRefreshTokenStore;
use App\Token\JwtSigner;

$signer = new JwtSigner($secret, leewaySeconds: 15);
$auth = new AuthService($signer, new InMemoryRefreshTokenStore());

$pair = $auth->issueTokens('user-42', ['user', 'editor']);
$rotated = $auth->refresh($pair->getRefreshToken());
```

## Running Tests

```bash
php tests/run.php
```

With Docker:

```bash
docker build -t php-jwt-auth-middleware .
docker run --rm php-jwt-auth-middleware
```

## License

MIT (c) 2021 Piotr Szewczyk
