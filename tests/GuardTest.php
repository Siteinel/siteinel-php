<?php

use Siteinel\Core\Challenge\L0Renderer;
use Siteinel\Php\Guard;
use Siteinel\Php\Settings;

/** @return array{string, list<string>} The token and the choices of a captcha page. */
function captcha(string $html): array
{
    preg_match('~name="'.L0Renderer::FIELD_TOKEN.'" value="([^"]+)"~', $html, $token);
    preg_match_all('~name="'.L0Renderer::FIELD_ANSWER.'" value="([^"]+)"~', $html, $answers);

    return [html_entity_decode($token[1]), array_map(html_entity_decode(...), $answers[1])];
}

test('people and search engines get the page, AI bots 403', function () {
    expect(outcome(arrive('8.8.4.4')))->toBe('page')
        ->and(outcome(arrive('192.0.2.10', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'])))->toBe('page');
    foreach (['GPTBot/1.3', 'Mozilla/5.0 (compatible; ClaudeBot/1.0)', 'NewAiBot/2'] as $bot) {
        expect(outcome(arrive('8.8.4.4', server: ['HTTP_USER_AGENT' => $bot])))->toBe('block');
    }
    expect(arrive('8.8.4.4', server: ['HTTP_USER_AGENT' => 'GPTBot/1.3'])?->status)->toBe(403)
        ->and(outcome(arrive('8.8.4.4', '/robots.txt', ['HTTP_USER_AGENT' => 'GPTBot/1.3'])))->toBe('page');
});

test('the owner opens and closes addresses, and spelling them another way does not help', function () {
    $settings = new Settings(closed: ['/', 'blog/drafts'], open: ['/blog/']);
    $bot = ['HTTP_USER_AGENT' => 'GPTBot/1.3'];
    $of = fn (string $uri, array $server = []): string => outcome(arrive('8.8.4.4', $uri, $server + $bot, $settings));

    expect($of('/blog/one'))->toBe('page')->and($of('/shop'))->toBe('block')->and($of('/blog/drafts/1'))->toBe('block')
        ->and($of('/blog/../shop'))->toBe('block')->and($of('/blog/%2e%2e/shop'))->toBe('block')->and($of('//shop'))->toBe('block')
        ->and($of('/blog/x.php/shop', ['SCRIPT_NAME' => '/blog.php', 'PATH_INFO' => '/shop']))->toBe('block');
});

test('only and except say what is checked at all', function () {
    $bot = ['HTTP_USER_AGENT' => 'GPTBot/1.3'];
    $only = new Settings(only: ['/login', '/checkout'], except: ['/checkout/webhook$']);

    expect(outcome(arrive('8.8.4.4', '/', $bot, $only)))->toBe('page')
        ->and(outcome(arrive('8.8.4.4', '/Login?x=1', $bot, $only)))->toBe('block')
        ->and(outcome(arrive('8.8.4.4', '/index.php/login', ['PATH_INFO' => '/login'] + $bot, $only)))->toBe('block')
        ->and(outcome(arrive('8.8.4.4', '/checkout/pay', $bot, $only)))->toBe('block')
        ->and(outcome(arrive('8.8.4.4', '/checkout/webhook', $bot, $only)))->toBe('page')
        ->and(outcome(arrive('8.8.4.4', '/checkout/webhook/../pay', $bot, $only)))->toBe('block');
});

test('listed addresses get a captcha, or 403 when the owner says so', function () {
    expect(outcome(arrive('198.51.100.7')))->toBe('challenge')->and(outcome(arrive('2001:db8:1::5')))->toBe('challenge')
        ->and(outcome(arrive('2001:db8:2::5')))->toBe('page')->and(outcome(arrive('203.0.113.5')))->toBe('challenge')
        ->and(outcome(arrive('203.0.113.5', settings: new Settings(blockListed: true))))->toBe('block');
});

test('the right answer opens the site, for that address only', function () {
    // Of the six choices one is right, and only the first answer to a captcha counts: so one captcha for each try.
    for ($try = 0, $at = 1_800_000_000_000, $passed = null; $try < 200 && $passed === null; $try++, $at += 90_000_000) {
        [$token, $answers] = captcha(arrive('198.51.100.7', '/blog/one?a=1', at: $at)->body ?? '');
        $post = [L0Renderer::FIELD_TOKEN => $token, L0Renderer::FIELD_ANSWER => $answers[0]];
        $response = arrive('198.51.100.7', '/blog/one?a=1', post: $post, at: $at + 3000);
        $passed = outcome($response) === 'pass' ? $response : null;
    }
    $at -= 90_000_000;
    expect($passed?->status)->toBe(303)->and($passed->headers['Location'])->toBe('/blog/one?a=1')->and($passed->allow['secure'])->toBeTrue();
    $cookies = ['siteinel_allow' => $passed->allow['value']];

    expect(outcome(arrive('198.51.100.7', cookies: $cookies, at: $at + 4000)))->toBe('page')
        ->and(outcome(arrive('198.51.100.8', cookies: $cookies, at: $at + 4000)))->toBe('challenge')
        ->and(outcome(arrive('198.51.100.7', cookies: $cookies, at: $at + 4_000_000)))->toBe('challenge')
        ->and(outcome(arrive('198.51.100.7', post: $post, at: $at + 5000)))->toBe('challenge') // The same answer again.
        ->and(outcome(arrive('198.51.100.7', server: ['HTTP_USER_AGENT' => 'GPTBot/1.3'], cookies: $cookies, at: $at + 4000)))->toBe('block');
});

test('five wrong captchas close the site for a day, but never to an address that people share', function () {
    $wrong = function (string $ip, array $server = [], int $at = 1_800_000_000_000): string {
        [$token] = captcha(arrive($ip, server: $server, at: $at)->body ?? '');

        return outcome(arrive($ip, server: $server, post: [L0Renderer::FIELD_TOKEN => $token, L0Renderer::FIELD_ANSWER => 'no'], at: $at + 3000));
    };
    $answers = array_map(fn (): string => $wrong('198.51.100.7'), range(1, Guard::WRONG_CAPTCHAS));
    expect($answers)->toBe(['challenge', 'challenge', 'challenge', 'challenge', 'block'])
        ->and(outcome(arrive('198.51.100.7', at: 1_800_000_060_000)))->toBe('block')
        ->and(outcome(arrive('198.51.100.8')))->toBe('challenge')
        ->and(outcome(arrive('198.51.100.7', at: 1_800_090_000_000)))->toBe('challenge');

    foreach (range(1, 7) as $i) {
        expect($wrong('198.51.100.9', ['HTTP_X_FORWARDED_FOR' => '8.8.'.$i.'.1']))->toBe('challenge');
        expect(outcome(arrive('198.51.100.10', server: ['HTTP_SEC_FETCH_SITE' => 'cross-site'], post: [L0Renderer::FIELD_TOKEN => 'x'])))->toBe('challenge');
    }
    expect(outcome(arrive('198.51.100.10')))->toBe('challenge');
});

test('a visitor who reads like a machine gets a captcha, a person who reads a lot does not', function () {
    $results = [];
    for ($i = 0; $i < 60; $i++) {
        $results[] = outcome(arrive('8.8.8.8', '/page/'.$i, ['HTTP_USER_AGENT' => $i % 2 === 0 ? 'curl/8.7' : 'python-requests/2.32'], at: 1_800_000_000_000 + $i * 100));
        expect(outcome(arrive('8.8.4.4', '/page/'.($i % 20), at: 1_800_000_000_000 + $i * 15_000)))->toBe('page');
    }
    expect($results[0])->toBe('page')->and(end($results))->toBe('challenge')
        ->and(outcome(arrive('8.8.8.8', settings: new Settings(behavior: false), at: 1_800_000_007_000)))->toBe('page');
});

test('behind a proxy the visitor is judged, and a forged header opens nothing', function () {
    expect(outcome(arrive('10.0.0.1', server: ['HTTP_X_FORWARDED_FOR' => '203.0.113.5'])))->toBe('challenge')
        ->and(outcome(arrive('203.0.113.5', server: ['HTTP_X_FORWARDED_FOR' => '8.8.4.4'])))->toBe('challenge')
        ->and(outcome(arrive('9.9.9.9', server: ['HTTP_X_FORWARDED_FOR' => '203.0.113.5'])))->toBe('page')
        ->and(outcome(arrive('9.9.9.9', server: ['HTTP_X_FORWARDED_FOR' => '203.0.113.5'], settings: new Settings(proxies: ['9.9.9.0/24']))))->toBe('challenge');
});

test('the captcha never sends anybody to another site', function () {
    expect(arrive('198.51.100.7', '//evil.test/')->body ?? '')->toContain('action="/"')->not->toContain('evil.test')
        ->and(arrive('198.51.100.7', '/\\evil.test')->body ?? '')->not->toContain('evil.test')
        ->and(arrive('198.51.100.7', '/"><script>x')->body ?? '')->not->toContain('<script>');
});
