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
}
