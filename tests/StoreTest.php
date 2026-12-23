<?php

use Siteinel\Php\Siteinel;
use Siteinel\Php\Store;

test('the bundled list is used, and brought in again when an update changed it', function () {
    $bundled = new Store(folder());
    expect($bundled->listFor('8.8.4.4')?->version)->toBeGreaterThan(20260000000000)->and($bundled->secret())->toHaveLength(64);

    $before = $bundled->secret();
    expect(store()->listFor('203.0.113.5')?->version)->toBe(1)->and(store()->secret())->toBe($before);
    $changed = new Store(folder(), listFile(['version' => 22, 'block' => []]));
    expect($changed->listFor('203.0.113.5')?->version)->toBe(22);
});

test('counters start again when their window ends', function () {
    $store = store();
    expect($store->hit('a', 'x', 10, 100))->toBe(1)->and($store->hit('a', 'x', 10, 105))->toBe(2)->and($store->count('a', 'x', 10, 109))->toBe(2)
        ->and($store->count('a', 'x', 10, 110))->toBe(0)->and($store->hit('a', 'x', 10, 110))->toBe(1)->and($store->hit('b', 'x', 10, 110))->toBe(1)
        ->and($store->distinct('a', 'p', '/1', 10, 100))->toBe(1)->and($store->distinct('a', 'p', '/1', 10, 101))->toBe(1)->and($store->distinct('a', 'p', '/2', 10, 101))->toBe(2);
    $store->prune(500);
    expect($store->count('a', 'x', 10, 111))->toBe(0);
    $store->hit('a', 'y', 10, 100);
    $store->forget('a', 'y');
    expect($store->count('a', 'y', 10, 101))->toBe(0);
});

test('addresses are never written down', function () {
    arrive('8.8.4.4', '/secret-page');
    $data = implode('', array_map(fn (string $file): string => (string) file_get_contents($file), glob(folder().'/siteinel.sqlite*') ?: []));
    expect($data)->not->toContain('8.8.4.4')->not->toContain('secret-page');
});

test('a public storage folder is refused, also one that does not exist yet', function () {
    mkdir(folder());
    $public = folder();
    foreach ([$public, $public.'/data', $public.'/a/b', $public.'/../'.basename($public).'/x'] as $folder) {
        expect(fn () => Siteinel::refusePublic($folder, $public))->toThrow(InvalidArgumentException::class);
    }
    Siteinel::refusePublic($public.'-data', $public);
    Siteinel::refusePublic(dirname($public), $public);
    Siteinel::refusePublic($public, '');
});
