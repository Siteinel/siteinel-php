<?php

/** The real thing: PHP's own web server, a page with one line at the top, and requests from this computer. */
test('a real site is protected, and stays up when the check breaks', function () {
    $public = folder().'-public';
    @mkdir($public);
    $line = fn (string $storage): string => '<?php require '.var_export(dirname(__DIR__).'/vendor/autoload.php', true).'; ini_set("error_log", '.var_export(folder().'/log', true).'); '
        .'Siteinel\Php\Siteinel::protect(storage: '.var_export($storage, true).', open: ["/open"], except: ["/health$"]); echo "the page";';
    file_put_contents($public.'/index.php', $line(folder()));
    $port = 18000 + random_int(0, 2000);
    $server = proc_open([PHP_BINARY, '-S', '127.0.0.1:'.$port, '-t', $public, $public.'/index.php'], [1 => ['file', folder().'.out', 'w'], 2 => ['file', folder().'.out', 'a']], $pipes, null, ['PHP_CLI_SERVER_WORKERS' => '4'] + getenv());
    $get = function (string $path, string $agent) use ($port): array {
        $body = @file_get_contents('http://127.0.0.1:'.$port.$path, false, stream_context_create(['http' => ['ignore_errors' => true, 'timeout' => 10, 'header' => "Accept-Language: en\r\n", 'user_agent' => $agent]]));

        return [$body, http_get_last_response_headers() ?? []];
    };
    try {
        for ($i = 0; $i < 50 && $get('/health', 'start')[0] === false; $i++) {
            usleep(100_000);
        }
        expect($get('/', CHROME['HTTP_USER_AGENT'])[0])->toBe('the page')->and($get('/open/1', 'GPTBot/1.3')[0])->toBe('the page');
        [$body, $headers] = $get('/', 'GPTBot/1.3');
        expect($body)->toBe("Access denied.\n")->and($headers[0])->toContain('403')->and(implode("\n", $headers))->toContain('X-Siteinel: block')->toContain('no-store');

        file_put_contents(folder().'/broken', '');
        file_put_contents($public.'/index.php', $line(folder().'/broken'));
        expect($get('/', 'GPTBot/1.3')[0])->toBe('the page')->and((string) file_get_contents(folder().'/log'))->toContain('Siteinel could not check a visitor');
    } finally {
        proc_terminate($server);
        proc_close($server);
        @unlink(folder().'.out');
        @unlink($public.'/index.php');
        @rmdir($public);
    }
})->skipOnWindows();
