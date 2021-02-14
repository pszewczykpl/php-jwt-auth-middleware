<?php

declare(strict_types=1);

namespace App\Middleware;

use App\Auth\RequireRole;
use App\Token\TokenPayload;
use ReflectionClass;
use ReflectionMethod;

final class RbacMiddleware implements MiddlewareInterface
{
    /**
     * @param class-string|object $controller
     */
    public function __construct(
        private string|object $controller,
        private string $method,
    ) {
    }

    public function process(Request $request, callable $next): Response
    {
        $requiredGroups = $this->collectRequiredRoles();
        if ($requiredGroups === []) {
            return $next($request);
        }

        $payload = $request->getAttribute(JwtAuthMiddleware::ATTR_AUTH_PAYLOAD);
        if (!$payload instanceof TokenPayload) {
            return Response::json(401, ['error' => 'unauthenticated']);
        }

        foreach ($requiredGroups as $anyOfRoles) {
            $matched = false;
            foreach ($anyOfRoles as $role) {
                if ($payload->hasRole($role)) {
                    $matched = true;
                    break;
                }
            }
            if (!$matched) {
                return Response::json(403, [
                    'error' => 'forbidden',
                    'required_any_of' => $anyOfRoles,
                ]);
            }
        }

        return $next($request);
    }

    /**
     * Each RequireRole attribute represents an OR-group; multiple attributes are AND-ed.
     *
     * @return list<string[]>
     */
    private function collectRequiredRoles(): array
    {
        $classRef = new ReflectionClass($this->controller);
        $methodRef = new ReflectionMethod($this->controller, $this->method);

        $attributes = array_merge(
            $classRef->getAttributes(RequireRole::class),
            $methodRef->getAttributes(RequireRole::class),
        );

        $groups = [];
        foreach ($attributes as $attr) {
            /** @var RequireRole $instance */
            $instance = $attr->newInstance();
            $groups[] = $instance->getRoles();
        }

        return $groups;
    }
}
