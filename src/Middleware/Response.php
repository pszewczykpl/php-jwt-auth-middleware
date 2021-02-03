<?php

declare(strict_types=1);

namespace App\Middleware;

final class Response
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        private int $statusCode,
        private string $body = '',
        private array $headers = [],
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function json(int $statusCode, array $data): self
    {
        return new self(
            statusCode: $statusCode,
            body: json_encode($data, JSON_THROW_ON_ERROR),
            headers: ['Content-Type' => 'application/json'],
        );
    }

    public function getStatusCode(): int
    {
        return $this->statusCode;
    }

    public function getBody(): string
    {
        return $this->body;
    }

    /**
     * @return array<string, string>
     */
    public function getHeaders(): array
    {
        return $this->headers;
    }
}
