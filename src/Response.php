<?php

declare(strict_types=1);

namespace Siteinel\Php;

use Siteinel\Core\Challenge\AllowToken;
use Siteinel\Core\Challenge\ResponseHeaders;

/** What a visitor gets instead of the page. */
final class Response
{
    public const HEADER = 'X-Siteinel';

    /**
     * @param  array<string, string>  $headers
     * @param  array{value: string, expires: int, secure: bool}|null  $allow  The cookie of a visitor who passed.
     */
    private function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body = '',
        public readonly ?array $allow = null,
    ) {}

    public static function refuse(string $text): self
    {
        return new self(403, ['Content-Type' => 'text/plain; charset=utf-8', self::HEADER => 'block'], $text."\n");
    }

    public static function captcha(string $html): self
    {
        return new self(403, ['Content-Type' => 'text/html; charset=utf-8', self::HEADER => 'challenge'], $html);
    }

    public static function pass(string $url, string $token, int $expires, bool $secure): self
    {
        return new self(303, ['Location' => $url, self::HEADER => 'pass'], '', ['value' => $token, 'expires' => $expires, 'secure' => $secure]);
    }

    public function send(): void
    {
        if (! headers_sent()) {
            http_response_code($this->status);
            foreach ($this->headers + ResponseHeaders::noStore() as $name => $value) {
                header($name.': '.$value);
            }
            if ($this->allow !== null) {
                setcookie(AllowToken::COOKIE, $this->allow['value'], ['expires' => $this->allow['expires'], 'path' => '/', 'secure' => $this->allow['secure'], 'httponly' => true, 'samesite' => 'Lax']);
            }
        }
        echo $this->body;
    }
}
