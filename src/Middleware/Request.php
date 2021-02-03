<?php

declare(strict_types=1);

namespace App\Middleware;

final class Request
{
    /** @var array<string, string> */
    private array $normalizedHeaders = [];

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed> $attributes
     */
    public function __construct(
        private string $method,
        private string $path,
        private array $headers = [],
        private array $attributes = [],
    ) {
        foreach ($headers as $key => $value) {
            $this->normalizedHeaders[strtolower($key)] = $value;
        }
    }

    public function getMethod(): string
    {
        return $this->method;
    }

    public function getPath(): string
    {
        return $this->path;
    }

    public function getHeader(string $name): ?string
    {
        return $this->normalizedHeaders[strtolower($name)] ?? null;
    }

    public function getAttribute(string $name, mixed $default = null): mixed
    {
        return $this->attributes[$name] ?? $default;
    }

    public function withAttribute(string $name, mixed $value): self
    {
        $next = $this->attributes;
        $next[$name] = $value;
        return new self($this->method, $this->path, $this->headers, $next);
    }
}
