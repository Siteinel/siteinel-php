<?php

use Siteinel\Core\Behavior\Detection;
use Siteinel\Php\Guard;
use Siteinel\Php\Response;
use Siteinel\Php\Settings;
use Siteinel\Php\Store;

const CHROME = [
    'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
    'HTTP_ACCEPT_LANGUAGE' => 'en-US,en;q=0.9', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document', 'HTTP_SEC_FETCH_SITE' => 'none',
];

/** A new folder for each test. */
function folder(): string
{
    static $folders = [];

    return $folders[test()->name()] ??= sys_get_temp_dir().'/siteinel-php-'.bin2hex(random_bytes(6));
}

/** A list with examples, instead of the bundled one. */
function listFile(array $more = []): string
{
    @mkdir(folder());
    file_put_contents(folder().'/list.json', json_encode($more + [
        'version' => 1, 'generated_at' => '2026-12-22T00:00:00Z', 'scope' => 'full',
        'block' => [
            ['cidr' => '198.51.100.0/24', 'confidence' => 0.8, 'source' => 'ai_openai'],
            ['cidr' => '203.0.113.5/32', 'confidence' => 0.99, 'source' => 'observed', 'confirmed' => true],
            ['cidr' => '2001:db8:1::/48', 'confidence' => 0.8, 'source' => 'observed'],
        ],
        'allow' => [['cidr' => '192.0.2.0/24', 'source' => 'google']],
        'policy' => ['version' => 1, 'cutoffs' => ['mid' => 0.4, 'high' => 0.7, 'confirmed' => 0.95], 'detection' => (new Detection)->toArray()],
        'ai_agents' => ['NewAiBot'],
    ]));

    return folder().'/list.json';
}

function store(): Store
{
    return new Store(folder(), listFile());
}

/**
 * @param  array<string, string>  $server
 * @param  array<string, string>  $cookies
 * @param  array<string, string>  $post
 */
function arrive(string $ip, string $uri = '/', array $server = [], ?Settings $settings = null, array $post = [], array $cookies = [], int $at = 1_800_000_000_000): ?Response
{
    $server += CHROME + ['REMOTE_ADDR' => $ip, 'REQUEST_URI' => $uri, 'HTTPS' => 'on', 'REQUEST_METHOD' => $post === [] ? 'GET' : 'POST', 'SCRIPT_NAME' => '/index.php'];

    return (new Guard(store(), $settings ?? new Settings, $server, $cookies, $post, $at))->check();
}

function outcome(?Response $response): string
{
    return $response === null ? 'page' : $response->headers[Response::HEADER];
}

uses()->afterEach(function () {
    foreach (glob(folder().'/{,.}*', GLOB_BRACE) ?: [] as $file) {
        is_file($file) && @unlink($file);
    }
    @rmdir(folder());
})->in(__DIR__);
